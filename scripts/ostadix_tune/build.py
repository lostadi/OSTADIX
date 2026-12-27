"""Private native build used by ostadix_tune.O. Never patch the input checkout."""
import hashlib
import json
import math
import shutil
import os
from pathlib import Path
import re
import subprocess
from statistics import median
import time

HERE = Path(__file__).resolve().parent
# Keep patches, inputs and resulting sources independently identifiable.
PATCHES = {
    "solver": ("hgraph/solve.rs",
               "30ba0b20a02cd084686c8c1535fd28de1fbd11b56b540f853da6037a503771e2",
               "ede141afaafd5163ce5aabd01e404b4e281d85476c29028cb8b1150a057f44af",
               "b2188340ec0d26a0a9c89cc2d13fddd90392895ca41aed955109f0376c03b68b"),
    "dominance": ("ocore/native_verify.rs",
                  "100b1df61b7f051686968b9e63f9e4cd22da8e80547bd768f644494eb365303c",
                  "ada531c543aaa3d7bbe91284d8c7e2866fe438fe18633c7a9b77aa294067467b",
                  "0383408f75b70b4b61706c7453ca8014a1c3e41a66d32e88f4b2aacb3bcf0bd2"),
}
GRAPH = "hgraph::solve::incremental_tests::"
DOM = "ocore::native_verify::tests::"
CHECKS = [GRAPH + "incremental_passes_match_full_scan_facts_and_budget_diagnostics",
          GRAPH + "reverse_chain_propagation_visits_grow_linearly",
          DOM + "dominance_matches_independent_node_removal_oracle",
          DOM + "dominance_intervals_keep_nonzero_entry_dead_nodes_and_sibling_subtrees_distinct",
          DOM + "verifies_large_linear_cfg_with_entry_defined_ssa_uses"]
BENCHES = {
    "solver": (GRAPH + "benchmark_reverse_chain_solver",
               r"reversed chain: 2000 edges; incremental (\S+), 11998 visits; full scan (\S+), 8004000 visits"),
    "dominance": (DOM + "native_dominance_query_benchmark",
                  r"native dominance 32768 blocks/queries: cached=(\S+), parent_walk=(\S+)"),
}


def digest(path):
    h = hashlib.sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda: f.read(1024*1024), b''):
            h.update(chunk)
    return h.hexdigest()


def require(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def duration(s):
    m = re.fullmatch(r"(\d+(?:\.\d+)?)(ns|µs|us|ms|s)", s)
    require(m and float(m[1]) > 0, "Invalid Rust time " + s)
    seconds = float(m[1]) * {'s': 1, 'ms': .001, 'us': 1e-6, 'µs': 1e-6, 'ns': 1e-9}[m[2]]
    require(math.isfinite(seconds) and seconds > 0, 'Invalid Rust time ' + s)
    return seconds


def check_test(text, name):
    summaries = [line for line in text.splitlines() if line.startswith('test result:')]
    require(text.count('test ' + name + ' ...') == 1 and len(summaries) == 1 and
            summaries[0].startswith('test result: ok. 1 passed; 0 failed; 0 ignored;'),
            'Expected exactly one passing test for ' + name)


def parse_trial(text, which):
    name, pattern = BENCHES[which]
    check_test(text, name)
    matches = re.findall(pattern, text)
    require(len(matches) == 1, 'Missing or ambiguous measurement for ' + which)
    optimized, reference = map(duration, matches[0])
    return dict(optimized_s=optimized, reference_s=reference)


def run(root, out, report, thermal_check):
    """Only source data from the committed checkout is staged in out/source."""
    src = out / 'source'
    target = out / 'target'
    jobs = int(os.environ.get('OSTADIX_TUNE_JOBS', '2'))
    require(jobs >= 1, 'OSTADIX_TUNE_JOBS must be positive')
    env = {k: v for k, v in os.environ.items() if not k.startswith(('GIT_', 'CARGO_TARGET_'))}
    for key in ('CARGO_ENCODED_RUSTFLAGS', 'CARGO_BUILD_TARGET', 'RUSTC_WRAPPER',
                'RUSTC', 'CARGO_BUILD_RUSTC', 'CARGO_BUILD_RUSTC_WRAPPER', 'CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER',
                'RUSTC_WORKSPACE_WRAPPER', 'RUSTFLAGS', 'CARGO_BUILD_RUSTFLAGS',
                'RUSTDOCFLAGS', 'RUST_TEST_THREADS'):
        env.pop(key, None)
    env.update(GIT_CEILING_DIRECTORIES=str(out), CARGO_TARGET_DIR=str(target),
               CARGO_PROFILE_TEST_DEBUG='0', CARGO_INCREMENTAL='0', CARGO_TERM_COLOR='never',
               RUSTFLAGS='-C target-cpu=native', PROPTEST_RNG_SEED='226')
    build = report['build'] = dict(commands=[], patches={}, jobs=jobs, rustflags=env['RUSTFLAGS'],
                                   release_overrides={k: v for k, v in env.items()
                                                      if k in ('CARGO_PROFILE_RELEASE_LTO',
                                                               'CARGO_PROFILE_RELEASE_CODEGEN_UNITS')})
    log = out / 'build.log'

    def execute(*argv, cwd=src):
        args = list(map(str, argv))
        step = {'argv': args}
        build['commands'].append(step)
        started = time.monotonic()
        with log.open('a', encoding='utf-8') as stream:
            print(json.dumps(args), flush=True, file=stream)
            result = subprocess.run(args, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                    text=True, errors='replace')
            stream.write(result.stdout)
        step.update(exit=result.returncode, seconds=time.monotonic()-started)
        require(result.returncode == 0, f'{args[0]} failed. See {log}')
        return result.stdout.strip()

    rev = execute('git', 'rev-parse', '--verify', 'HEAD^{commit}', cwd=root)
    build['source_commit'] = rev
    src.mkdir()
    archive = out / 'source.tar'
    execute('git', 'archive', '--output', archive, rev, cwd=root)
    execute('tar', '-xf', archive)
    archive.unlink()
    for name, (relative, patch_hash, before, after) in PATCHES.items():
        module = src / 'crates/ostadix-api/src' / relative
        patch = HERE / (name + '.patch')
        initial = digest(module)
        require(initial in (before, after), 'Unreviewed source revision for ' + relative)
        require(digest(patch) == patch_hash, 'Unexpected patch digest for ' + name)
        if initial == before:
            execute('git', 'apply', '--whitespace=error', patch)
        require(digest(module) == after, 'Unexpected result for ' + relative)
        build['patches'][name] = dict(input=initial, patch=patch_hash, output=after, applied=initial != after)
    build['lock_sha256'] = digest(src / 'Cargo.lock')
    build['rustc'] = execute('rustc', '-vV')
    build['cargo'] = execute('cargo', '-V')
    host = execute('rustc', '--print', 'host-tuple')
    require(re.fullmatch(r'[a-zA-Z0-9_.-]+', host), 'Invalid Rust host')
    machine = report['host']['machine'].lower()
    prefix = host.split('-')[0]
    aliases = {'arm64': 'aarch64', 'amd64': 'x86_64', 'ppc64le': 'powerpc64le',
               'ppc64': 'powerpc64', 'armv7l': 'armv7', 'riscv64': 'riscv64gc'}
    require(prefix == machine or prefix == aliases.get(machine), 'Rust host and CPU do not match')
    build['host'] = host
    # Bind Cargo to the same rustc launcher we queried from the staging tree.
    env['RUSTC'] = shutil.which('rustc') or 'rustc'
    target_info = execute('rustc', '--print', 'target-cpus')
    build['native_target'] = next((line.strip() for line in target_info.splitlines()
                                   if line.strip().startswith('native ')), None)
    require(build['native_target'], 'rustc has no native CPU for this host')
    common = ['--locked', '-j', str(jobs), '--target', host]
    api = ['cargo', 'test', *common, '-p', 'ostadix-api', '--lib', '--']
    codegen = ['cargo', 'test', *common, '-p', 'ostadix', '--bin', 'olangc', '--']
    for name in [*CHECKS, 'tests::generated_runtime_includes_hgraph_modules']:
        command = codegen if name.startswith('tests::') else api
        result = execute(*command, '--exact', name, '--test-threads=1')
        check_test(result, name)
    build['checks_passed'] = len(CHECKS) + 1
    build['benchmarks'] = {}
    lines = []
    for which, (name, _) in BENCHES.items():
        trials = []
        build['benchmarks'][which] = {'trials': trials}
        for _ in range(3):
            start_c = thermal_check()
            output = execute(*api, '--ignored', '--exact', name, '--nocapture', '--test-threads=1')
            trials.append(parse_trial(output, which))
            trials[-1].update(before_C=start_c, after_C=thermal_check())
        first, second = [median(t[k] for t in trials) for k in ('reference_s', 'optimized_s')]
        build['benchmarks'][which].update(reference_s=first, optimized_s=second, ratio=first / second)
        lines.append(f'{which} debug test: {first*1e3:.3f} -> {second*1e3:.3f} ms ({first/second:.2f}x)')
    execute('cargo', 'build', *common, '--release', '-p', 'ostadix',
            '--bin', 'O', '--bin', 'olangc', '--bin', 'ocorec')
    binaries = target / host / 'release'
    build['executables'] = {name: digest(binaries / name) for name in ('O', 'olangc', 'ocorec')}
    probe = json.loads(execute(binaries / 'O', '--json', '--eval',
                               'O^(python^(6 * 7)_python)_O', src / 'backends'))
    require(probe.get('ok') and probe['value'] == {'t': 'number', 'v': {'kind': 'int', 'v': '42'}},
            'Native O did not return 42')
    build['smoke'] = 42
    # Verify that olangc also propagates both algorithms into new application projects.
    sample = out / 'smoke.O'
    sample.write_text('O^(python^(6 * 7)_python)_O\n')
    generated = out / 'generated'
    execute(binaries / 'olangc', sample, '--materialize-only', generated,
            '--shim-dir', src / 'backends')
    build['generated_sources'] = {}
    for name, (relative, _, _, expected) in PATCHES.items():
        actual = digest(generated / 'src' / relative)
        require(actual == expected, 'Generated source mismatch for ' + relative)
        build['generated_sources'][name] = actual
    # Only expose the short path after both checks succeed.
    (out / 'bin').symlink_to(binaries.relative_to(out), target_is_directory=True)
    lines.extend([f'Native tools: {out / "bin"}', f'Matching backends: {src / "backends"}'])
    return lines
