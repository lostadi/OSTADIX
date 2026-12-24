//! Acceptance tests for `ocorec --emit exe`: O-core source in, a standalone
//! Linux executable out, executed on this host's own ISA.
//!
//! Expected output is recomputed here in Rust. Nothing is read back from
//! another O-core emission, so a shared code-generation fault cannot agree
//! with itself. Foreign-ISA artifacts are never executed by this file.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use std::fmt::Write as _;
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const TARGET: &str = "x86_64-unknown-none";
const PLATFORM: &str = "linux_x86_64.oc";
const MACHINE: u16 = 62;

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/ocore_native_exe")
        .join(name)
}

/// Every external program an ordinary toolchain route could reach for.
const EXTERNAL_TOOLS: [&str; 12] = [
    "clang", "gcc", "cc", "as", "ld", "ld.lld", "lld", "llvm-mc", "llc", "python3", "sh", "objcopy",
];

/// A PATH whose every tool records that it was started. An executable built
/// under it, with no record left behind, was built without any of them.
struct Tripwire {
    bin: PathBuf,
    log: PathBuf,
}

impl Tripwire {
    fn new(directory: &Path) -> Self {
        let bin = directory.join("tripwire-bin");
        let log = directory.join("tripwire.log");
        fs::create_dir_all(&bin).unwrap();
        for tool in EXTERNAL_TOOLS {
            let path = bin.join(tool);
            let script = format!("#!/bin/sh\necho {tool} >> '{}'\nexit 97\n", log.display());
            fs::write(&path, script).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        }
        Self { bin, log }
    }
}

fn compile(sources: &[PathBuf], output: &Path, extra: &[&str]) -> Output {
    let directory = output.parent().unwrap();
    let tripwire = Tripwire::new(directory);
    let result = Command::new(env!("CARGO_BIN_EXE_ocorec"))
        .args(sources)
        .args(["--target", TARGET, "--emit", "exe"])
        .args(extra)
        .arg("-o")
        .arg(output)
        .env("PATH", &tripwire.bin)
        .output()
        .expect("start ocorec");
    assert!(
        !tripwire.log.exists(),
        "an external tool was started: {}",
        fs::read_to_string(&tripwire.log).unwrap_or_default()
    );
    result
}

fn program(names: &[&str]) -> Vec<PathBuf> {
    let mut sources = vec![fixture(PLATFORM)];
    sources.extend(names.iter().map(|name| fixture(name)));
    sources
}

/// Compile, check the container, run it, and return (stdout, exit status).
fn build_and_run(sources: &[PathBuf]) -> (String, Option<i32>) {
    let directory = tempfile::tempdir().unwrap();
    let output = directory.path().join("program");
    let compiled = compile(sources, &output, &[]);
    assert!(
        compiled.status.success(),
        "{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    assert_standalone_elf(&fs::read(&output).unwrap());
    // An empty environment and no inherited descriptors beyond stdio: the
    // executable must not depend on a loader, libc or the caller's setup.
    let run = Command::new(&output).env_clear().output().unwrap();
    assert!(run.stderr.is_empty(), "{run:?}");
    (String::from_utf8(run.stdout).unwrap(), run.status.code())
}

fn u16_at(image: &[u8], at: usize) -> u16 {
    u16::from_le_bytes(image[at..at + 2].try_into().unwrap())
}
fn u32_at(image: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(image[at..at + 4].try_into().unwrap())
}
fn u64_at(image: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(image[at..at + 8].try_into().unwrap())
}

/// ET_EXEC for this ISA, loadable segments only, no writable-and-executable
/// mapping, and an entry point inside an executable segment.
fn assert_standalone_elf(image: &[u8]) {
    assert_eq!(&image[..7], b"\x7fELF\x02\x01\x01");
    assert_eq!(u16_at(image, 16), 2, "ET_EXEC");
    assert_eq!(u16_at(image, 18), MACHINE);
    assert_eq!((u64_at(image, 40), u16_at(image, 60)), (0, 0), "sections");
    let entry = u64_at(image, 24);
    let mut entry_is_executable = false;
    for index in 0..usize::from(u16_at(image, 56)) {
        let at = u64_at(image, 32) as usize + 56 * index;
        assert_eq!(
            u32_at(image, at),
            1,
            "only PT_LOAD: no PT_INTERP/PT_DYNAMIC"
        );
        let flags = u32_at(image, at + 4);
        assert_ne!(flags & 3, 3, "a segment is writable and executable");
        let (offset, vaddr) = (u64_at(image, at + 8), u64_at(image, at + 16));
        let (filesz, memsz) = (u64_at(image, at + 32), u64_at(image, at + 40));
        assert_eq!(offset % 4096, vaddr % 4096);
        assert!(offset + filesz <= image.len() as u64 && filesz <= memsz);
        entry_is_executable |= flags & 1 != 0 && (vaddr..vaddr + memsz).contains(&entry);
    }
    assert!(entry_is_executable);
}

fn hex_lines(values: impl IntoIterator<Item = u64>) -> String {
    let mut text = String::new();
    for value in values {
        writeln!(text, "{value:016x}").unwrap();
    }
    text
}

#[test]
fn hello_world_writes_and_exits_through_raw_system_calls() {
    let (stdout, status) = build_and_run(&program(&["hello.oc"]));
    assert_eq!((stdout.as_str(), status), ("Hello, Lee\n", Some(0)));
}

#[test]
fn integer_arithmetic_matches_an_independent_model_at_every_boundary() {
    const OPERANDS: [u64; 12] = [
        0,
        1,
        2,
        7,
        255,
        1 << 15,
        (1 << 31) - 1,
        1 << 31,
        u32::MAX as u64,
        i64::MAX as u64,
        1 << 63,
        u64::MAX,
    ];
    let mut expected = Vec::new();
    for a in OPERANDS {
        for b in OPERANDS {
            let count = b as u32 & 63;
            expected.extend([a.wrapping_add(b), a.wrapping_sub(b), a.wrapping_mul(b)]);
            expected.extend([a & b, a | b, a ^ b, !a, a.wrapping_neg()]);
            expected.extend([a << count, a >> count]);
            if b != 0 {
                expected.extend([a / b, a % b]);
            }
            let bit = |holds: bool, at: u32| u64::from(holds) << at;
            expected.push(
                bit(a == b, 0)
                    | bit(a != b, 1)
                    | bit(a < b, 2)
                    | bit(a <= b, 3)
                    | bit(a > b, 4)
                    | bit(a >= b, 5),
            );
            let (x, y) = (a as i64, b as i64);
            expected.push((x >> count) as u64);
            if y != 0 && !(x == i64::MIN && y == -1) {
                expected.extend([(x / y) as u64, (x % y) as u64]);
            }
            expected.push(bit(x < y, 0) | bit(x <= y, 1) | bit(x > y, 2) | bit(x >= y, 3));
            expected.extend([
                u64::from((a as u8).wrapping_add(b as u8)),
                u64::from((a as u16).wrapping_mul(b as u16)),
                u64::from((a as u32).wrapping_sub(b as u32)),
                (a as i8).wrapping_add(b as i8) as u64,
                (a as i16).wrapping_sub(b as i16) as u64,
                (a as i32).wrapping_mul(b as i32) as u64,
                ((a as i32) >> 3) as u64,
                u64::from((a as u32) >> 3),
            ]);
        }
    }
    let (stdout, status) = build_and_run(&program(&["io.oc", "arithmetic.oc"]));
    assert_eq!(status, Some(0));
    assert_eq!(stdout, hex_lines(expected));
}

#[test]
fn branches_loops_recursion_and_indirect_calls_match_an_independent_model() {
    let is_prime = |n: u64| (2..n).take_while(|d| d * d <= n).all(|d| n % d != 0);
    let prime_sum = (2..1000).filter(|n| is_prime(*n)).sum();
    let collatz = std::iter::successors(Some(27u64), |n| {
        (*n != 1).then(|| if n % 2 == 0 { n / 2 } else { 3 * n + 1 })
    })
    .count() as u64
        - 1;
    let weighted = (1..=11).map(|n| n * n).sum();
    // A(2, n) = 2n + 3; then the table of indirect calls on 27, then the
    // branch classification of -3, -10, 0, 100, 5 and 10.
    let expected = [
        prime_sum,
        2 * 9 + 3,
        weighted,
        54,
        729,
        collatz,
        1,
        4,
        2,
        2,
        4,
        3,
    ];
    let (stdout, status) = build_and_run(&program(&["io.oc", "control.oc"]));
    assert_eq!(status, Some(7), "the exit status is the program's own");
    assert_eq!(stdout, hex_lines(expected));
}

#[test]
fn static_data_and_over_aligned_frames_keep_their_values() {
    const WIDE: u64 = 0xcbf2_9ce4_8422_2325;
    let mut expected = vec![2, 3, 5, 7, 251];
    expected.extend([-32768i64 as u64, -1i64 as u64, 32767]);
    expected.extend([u64::from(u32::MAX), 0x1234_5678]);
    expected.extend([1 << 63, -7i64 as u64, 0, i64::MAX as u64]);
    expected.extend([1, 2, 3, 40000, 50000, 65535]);
    expected.extend([129, WIDE, -2i64 as u64, 0xdead_beef]);
    expected.push(WIDE.wrapping_add(0x100_0000_01b3));
    expected.extend([0, 7]);
    expected.extend([42, 43]);
    expected.extend([0, 0, 77]);
    // @align(64) and @align(4096) locals live in a realigned frame.
    expected.extend([0, 21, 21]);
    expected.extend([0, 200, !5]);
    let (stdout, status) = build_and_run(&program(&["io.oc", "data.oc"]));
    assert_eq!(status, Some(0));
    assert_eq!(stdout, hex_lines(expected));
}

/// The shared conformance corpus, whose C oracle prints the same digest line.
#[test]
fn conformance_corpus_runs_without_a_c_object() {
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut digest = 0xcbf2_9ce4_8422_2325u64;
    let mut mix = |value: u64| digest = (digest ^ value).wrapping_mul(0x100_0000_01b3);
    for index in 0u32..4096 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let (a, b, count) = (state, (state ^ (state >> 31)) | 1, index & 63);
        mix((a.wrapping_add(b) ^ a.wrapping_sub(b) ^ a.wrapping_mul(b))
            .wrapping_add(a / b)
            .wrapping_add(a % b)
            .wrapping_add(a << count)
            .wrapping_add(a >> count));
        let (x, y) = (a as i64, ((b & i64::MAX as u64) as i64).max(1));
        mix(((x / y) as u64)
            .wrapping_add((x % y) as u64)
            .wrapping_add((x >> count) as u64)
            .wrapping_add((x << count) as u64));
        let (na, nb) = (a as u8, (a >> 8) as u16);
        let (nc, nd) = ((a >> 24) as i8, (a >> 32) as i16);
        mix(u64::from(!na / 3)
            .wrapping_add(u64::from(na.wrapping_neg() / 5))
            .wrapping_add(u64::from(!nb / 7))
            .wrapping_add(u64::from(nb.wrapping_neg() / 11))
            .wrapping_add((nc.wrapping_neg() / 3) as u64)
            .wrapping_add((!nd / 7) as u64));
    }
    let stack = [
        250,
        -128i64 as u64,
        65530,
        -32768i64 as u64,
        0xf123_4567,
        i64::from(i32::MIN) as u64,
        0xf123_4567_89ab_cdef,
        i64::MIN as u64,
        0x7fff_ffff_ffff_fffe,
        -123_456_789i64 as u64,
        -99i64 as u64,
        0x8bad,
    ];
    let stack = (1u64..).zip(stack).fold(0u64, |sum, (weight, value)| {
        sum.wrapping_add(weight.wrapping_mul(value))
    });
    let layout = (1u64..)
        .zip([1, 2, 4, 8, 1, 2, 4, 8, 8, 8])
        .map(|(weight, size)| weight * size)
        .sum::<u64>();
    let mut sources = program(&["io.oc", "conformance_main.oc"]);
    let shared = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    sources.push(shared.join("ocore_native_equivalence.oc"));
    sources.push(shared.join("ocore_native_wrapper_client.oc"));
    let (stdout, status) = build_and_run(&sources);
    assert_eq!(status, Some(0), "{stdout}");
    assert_eq!(
        stdout,
        format!("OCORE-NATIVE-EQUIVALENCE digest={digest:016x} cases=12288\n")
            + &hex_lines([stack, layout])
    );
}

#[test]
fn serialized_mir_compiles_to_the_same_executable_as_its_source() {
    let directory = tempfile::tempdir().unwrap();
    let document = directory.path().join("program.mir.json");
    let written = Command::new(env!("CARGO_BIN_EXE_ocorec"))
        .args(program(&["io.oc", "data.oc"]))
        .args(["--target", TARGET, "--emit", "mir-file", "-o"])
        .arg(&document)
        .output()
        .unwrap();
    assert!(written.status.success(), "{written:?}");
    let (from_mir, from_source) = (
        directory.path().join("from-mir"),
        directory.path().join("from-source"),
    );
    let compiled = compile(&[document], &from_mir, &["--input-kind", "ocore-mir"]);
    assert!(compiled.status.success(), "{compiled:?}");
    let compiled = compile(&program(&["io.oc", "data.oc"]), &from_source, &[]);
    assert!(compiled.status.success(), "{compiled:?}");
    assert_eq!(fs::read(from_mir).unwrap(), fs::read(from_source).unwrap());
}

#[test]
fn repeated_compilation_in_other_directories_is_byte_identical() {
    let images: Vec<Vec<u8>> = (0..3)
        .map(|_| {
            let directory = tempfile::tempdir().unwrap();
            let output = directory.path().join("program");
            let compiled = compile(&program(&["io.oc", "data.oc"]), &output, &[]);
            assert!(compiled.status.success(), "{compiled:?}");
            fs::read(output).unwrap()
        })
        .collect();
    assert!(images.windows(2).all(|pair| pair[0] == pair[1]));
}

/// Compile inline source that must be refused; the destination, which already
/// holds unrelated bytes, must survive untouched.
fn refusal(source: &str) -> String {
    let directory = tempfile::tempdir().unwrap();
    let input = directory.path().join("input.oc");
    let output = directory.path().join("existing");
    fs::write(&input, source).unwrap();
    fs::write(&output, "previous artifact").unwrap();
    let compiled = compile(&[input], &output, &[]);
    assert_eq!(compiled.status.code(), Some(1), "{compiled:?}");
    assert_eq!(fs::read(&output).unwrap(), b"previous artifact");
    String::from_utf8(compiled.stderr).unwrap()
}

#[test]
fn unsupported_operations_are_refused_by_name() {
    let halt =
        refusal("module m;\n@no_mangle\npub unsafe fn _start() -> never { halt(); loop {} }\n");
    assert!(halt.contains("privileged instruction 'hlt'"), "{halt}");
    let assembly = refusal(
        "module m;\n@no_mangle\npub unsafe fn _start() -> never { asm!(\"nop\"); loop {} }\n",
    );
    assert!(assembly.contains("inline asm!"), "{assembly}");
}

#[test]
fn unresolved_symbols_and_a_missing_entry_are_refused_by_name() {
    let missing = refusal(
        "module m;\nextern \"C\" fn elsewhere() -> u64;\n@no_mangle\npub unsafe fn _start() -> never { syscall1(60, elsewhere()); loop {} }\n",
    );
    assert!(
        missing.contains("unresolved symbol 'elsewhere'"),
        "{missing}"
    );
    let entry = refusal("module m;\npub fn helper() -> u64 { return 1; }\n");
    assert!(entry.contains("_start"), "{entry}");
}

#[test]
fn an_output_that_is_the_input_is_refused_through_every_alias() {
    let directory = tempfile::tempdir().unwrap();
    let source = fs::read(fixture("hello.oc")).unwrap();
    let input = directory.path().join("hello.oc");
    fs::write(&input, &source).unwrap();
    let (soft, hard) = (directory.path().join("soft"), directory.path().join("hard"));
    symlink(&input, &soft).unwrap();
    fs::hard_link(&input, &hard).unwrap();
    for output in [&input, &soft, &hard] {
        let compiled = compile(&[fixture(PLATFORM), input.clone()], output, &[]);
        assert!(!compiled.status.success(), "{compiled:?}");
        assert_eq!(fs::read(&input).unwrap(), source);
    }
}
