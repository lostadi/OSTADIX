//! Acceptance tests for `ocorec --emit exe`: O-core source in, a standalone
//! Linux executable out, executed.
//!
//! The host's own ISA runs natively. OCORE_TEST_QEMU_AARCH64 and
//! OCORE_TEST_QEMU_RISCV64 name Linux user-mode emulators for the other two;
//! without them those executables are still built and inspected, but a test
//! says that it did not run them.
//!
//! Expected output is recomputed here in Rust. Nothing is read back from
//! another O-core emission, so a shared code-generation fault cannot agree
//! with itself.
#![cfg(target_os = "linux")]

use std::fmt::Write as _;
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

struct Platform {
    architecture: &'static str,
    target: &'static str,
    /// The fixture that holds this platform's system call numbers.
    numbers: &'static str,
    machine: u16,
    /// Names the emulator to use when this is not the host.
    emulator: &'static str,
    /// The privileged instruction behind `halt()`.
    halt: &'static str,
    /// The instruction that selects the exit_group system call.
    exit_group: &'static [u8],
    /// The signal a failed bounds check raises.
    trap: i32,
    /// Exits with the first word of the initial stack.
    naked_start: &'static str,
}

const PLATFORMS: [Platform; 3] = [
    Platform {
        architecture: "x86_64",
        target: "x86_64-unknown-none",
        numbers: "linux_x86_64.oc",
        machine: 62,
        emulator: "OCORE_TEST_QEMU_X86_64",
        halt: "hlt",
        exit_group: &[0xb8, 231, 0, 0, 0], // mov eax, 231
        trap: 4,
        naked_start: r#"asm!("mov rdi, qword ptr [rsp]"); asm!("mov eax, 60"); asm!("syscall");"#,
    },
    Platform {
        architecture: "aarch64",
        target: "aarch64-unknown-none",
        numbers: "linux_generic.oc",
        machine: 183,
        emulator: "OCORE_TEST_QEMU_AARCH64",
        halt: "wfi",
        exit_group: &0xd280_0bc8_u32.to_le_bytes(), // mov x8, #94
        trap: 5,
        naked_start: r#"asm!("ldr x0, [sp]"); asm!("mov x8, #93"); asm!("svc #0");"#,
    },
    Platform {
        architecture: "riscv64",
        target: "riscv64-unknown-none",
        numbers: "linux_generic.oc",
        machine: 243,
        emulator: "OCORE_TEST_QEMU_RISCV64",
        halt: "wfi",
        exit_group: &0x05e0_0893_u32.to_le_bytes(), // li a7, 94
        trap: 4,
        naked_start: r#"asm!("ld a0, 0(sp)"); asm!("li a7, 93"); asm!("ecall");"#,
    },
];

impl Platform {
    /// How to start this platform's executables here, if that is possible.
    fn start(&self, executable: &Path) -> Option<Command> {
        if self.architecture == std::env::consts::ARCH {
            return Some(Command::new(executable));
        }
        let Some(emulator) = std::env::var_os(self.emulator) else {
            eprintln!(
                "{}: built and inspected but NOT executed; {} is not set",
                self.target, self.emulator
            );
            return None;
        };
        let mut command = Command::new(emulator);
        command.arg(executable);
        Some(command)
    }
}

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

fn compile(platform: &Platform, sources: &[PathBuf], output: &Path, extra: &[&str]) -> Output {
    let directory = output.parent().unwrap();
    let tripwire = Tripwire::new(directory);
    let result = Command::new(env!("CARGO_BIN_EXE_ocorec"))
        .args(sources)
        .args(["--target", platform.target, "--emit", "exe"])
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

fn program(platform: &Platform, names: &[&str]) -> Vec<PathBuf> {
    let mut sources = vec![fixture(platform.numbers)];
    sources.extend(names.iter().map(|name| fixture(name)));
    sources
}

/// Compile and check the container, then run it if this host can.
fn build_and_run(platform: &Platform, sources: &[PathBuf], arguments: &[&str]) -> Option<Output> {
    let directory = tempfile::tempdir().unwrap();
    let output = directory.path().join("program");
    let compiled = compile(platform, sources, &output, &[]);
    assert!(
        compiled.status.success(),
        "{}: {}",
        platform.target,
        String::from_utf8_lossy(&compiled.stderr)
    );
    assert_standalone_elf(&fs::read(&output).unwrap(), platform.machine);
    // An empty environment and no inherited descriptors beyond stdio: the
    // executable must not depend on a loader, libc or the caller's setup.
    let mut command = platform.start(&output)?;
    Some(command.args(arguments).env_clear().output().unwrap())
}

/// Every platform's build of these fixtures prints `stdout` and exits with
/// `status`.
fn expect_run(names: &[&str], stdout: &str, status: i32) {
    for platform in &PLATFORMS {
        let sources = program(platform, names);
        if let Some(run) = build_and_run(platform, &sources, &[]) {
            assert_eq!(run.status.code(), Some(status), "{}", platform.target);
            let printed = String::from_utf8(run.stdout).unwrap();
            assert_eq!(printed, stdout, "{}", platform.target);
            assert!(run.stderr.is_empty(), "{}", platform.target);
        }
    }
}

/// Run one inline module on every platform and hand each result to `check`.
fn run_inline(source: &str, arguments: &[&str], check: impl Fn(&Platform, &Output)) {
    let directory = tempfile::tempdir().unwrap();
    let input = directory.path().join("input.oc");
    fs::write(&input, source).unwrap();
    for platform in &PLATFORMS {
        if let Some(run) = build_and_run(platform, std::slice::from_ref(&input), arguments) {
            check(platform, &run);
        }
    }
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

/// ET_EXEC for this ISA, loadable segments only, none of them writable and
/// executable, no page shared between two of them, and an entry point inside
/// an executable one.
fn assert_standalone_elf(image: &[u8], machine: u16) {
    assert_eq!(&image[..7], b"\x7fELF\x02\x01\x01");
    assert_eq!(u16_at(image, 16), 2, "ET_EXEC");
    assert_eq!(u16_at(image, 18), machine);
    assert_eq!((u64_at(image, 40), u16_at(image, 60)), (0, 0), "sections");
    let entry = u64_at(image, 24);
    let (mut entry_is_executable, mut next_free_page) = (false, 0);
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
        let align = u64_at(image, at + 48);
        assert!(align.is_power_of_two() && align >= 4096);
        assert_eq!(offset % align, vaddr % align);
        assert!(vaddr / align >= next_free_page, "two segments share a page");
        next_free_page = (vaddr + memsz).div_ceil(align);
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
    expect_run(&["hello.oc"], "Hello, Lee\n", 0);
}

/// The same bytes as the executable that was first written by hand, before the
/// compiler could write one: two headers, 33 bytes of code and 11 of text.
#[test]
fn a_program_without_a_frame_is_only_its_headers_and_its_own_bytes() {
    let directory = tempfile::tempdir().unwrap();
    let output = directory.path().join("hello");
    let result = compile(&PLATFORMS[0], &[fixture("hello_minimal.oc")], &output, &[]);
    assert!(result.status.success(), "{result:?}");
    let image = fs::read(&output).unwrap();
    assert_standalone_elf(&image, PLATFORMS[0].machine);
    let code = b"\xb8\x01\0\0\0\xbf\x01\0\0\0\x48\x8d\x35\x10\0\0\0\xba\x0b\0\0\0\x0f\x05\
        \xb8\x3c\0\0\0\x31\xff\x0f\x05";
    assert_eq!(image[120..], [&code[..], b"Hello, Lee\n"].concat());
    assert_eq!((image.len(), u64_at(&image, 24)), (164, 0x40_0078));
    if let Some(mut command) = PLATFORMS[0].start(&output) {
        let ran = command.output().unwrap();
        assert_eq!(
            (&ran.stdout[..], ran.status.code()),
            (&b"Hello, Lee\n"[..], Some(0))
        );
    }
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
            expected.extend(a.checked_div(b));
            expected.extend(a.checked_rem(b));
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
    expect_run(&["io.oc", "arithmetic.oc"], &hex_lines(expected), 0);
}

#[test]
fn branches_loops_recursion_and_indirect_calls_match_an_independent_model() {
    let is_prime = |n: u64| {
        (2..n)
            .take_while(|d| d * d <= n)
            .all(|d| !n.is_multiple_of(d))
    };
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
    expect_run(&["io.oc", "control.oc"], &hex_lines(expected), 7);
}

/// Static data byte by byte, padding included. The program is one of
/// ocorec_native_exe_acceptance.py, which also runs it as an assembler and a
/// linker make it from the assembly.
#[test]
fn static_data_has_the_bytes_of_its_layout() {
    let mut expected = Vec::new();
    let mut field = |value: i64, width: usize, padding: usize| {
        expected.extend_from_slice(&value.to_le_bytes()[..width]);
        expected.resize(expected.len() + padding, 0);
    };
    for (tag, wide, half, word) in [(1, -2, -3, 4), (5, 6, 32767, -8)] {
        field(tag, 1, 7);
        field(wide, 8, 0);
        field(half, 2, 2);
        field(word, 4, 0);
    }
    for (wide, last) in [(9, 10), (11, 12), (0, 0)] {
        field(wide, 8, 0);
        field(last, 1, 7);
    }
    for (values, width, padding) in [
        // The number of a variant, and room for the payload of another one.
        (&[3, 0, 2, 2][..], 1, 7),
        (&[1, 0, 1], 1, 0),
        (&[513, 0, 1027, 65534, 255], 2, 0),
        (&[-2, 0, 2147483647], 4, 0),
        (&[14, 15, 16, 17, 0, 0], 1, 0),
    ] {
        values
            .iter()
            .for_each(|value| field(*value, width, padding));
    }
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ocorec_native_exe");
    for platform in &PLATFORMS {
        let system = format!("sys_{}.oc", platform.architecture);
        let sources = [fixtures.join("static_layout.oc"), fixtures.join(system)];
        if let Some(run) = build_and_run(platform, &sources, &[]) {
            assert_eq!(run.stdout, expected, "{}", platform.target);
            assert_eq!(run.status.code(), Some(0), "{}", platform.target);
        }
    }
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
    expected.extend([0, 7, 0, 6]);
    expected.extend([42, 43]);
    expected.extend([0, 0, 77]);
    // @align(64) and @align(4096) locals live in a realigned frame.
    expected.extend([0, 21, 21]);
    expected.extend([0, 200, !5]);
    expect_run(&["io.oc", "data.oc"], &hex_lines(expected), 0);
}

#[test]
fn atomics_match_an_independent_model_and_spare_their_neighbours() {
    let mut expected = Vec::new();
    for bits in [8, 16, 32, 64] {
        let start = u64::MAX >> (64 - bits) ^ 5;
        let sum = start.wrapping_add(10) & (u64::MAX >> (64 - bits));
        // Each operation returns the value it found.
        expected.extend([start, sum, 77, 77, 5]);
    }
    expected.extend([1, 200, 3, 4]);
    expected.extend([200, 7, 9, 200, 200, 5]);
    expect_run(&["io.oc", "atomics.oc"], &hex_lines(expected), 0);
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
    let sources = [
        "io.oc",
        "conformance_main.oc",
        "../ocore_native_equivalence.oc",
        "../ocore_native_wrapper_client.oc",
    ];
    let expected = format!("OCORE-NATIVE-EQUIVALENCE digest={digest:016x} cases=12288\n");
    expect_run(&sources, &(expected + &hex_lines([stack, layout])), 0);
}

#[test]
fn the_entry_signature_decides_what_start_receives_and_returns() {
    let module = |start: &str| {
        format!(
            "module m;\nfn seven(value: u64) -> u64 {{ return value - 2; }}\n\
             @no_mangle\npub unsafe fn _start{start}\n"
        )
    };
    for (start, status) in [
        // The first word of the initial stack is argc.
        ("(stack: *const u64) -> u64 { return stack[0]; }", 3),
        ("() -> i32 { return 41; }", 41),
        // The 7 and 9 stay in the registers that a status would come from.
        ("() -> void { seven(9); }", 0),
    ] {
        run_inline(&module(start), &["one", "two"], |platform, run| {
            assert_eq!(
                run.status.code(),
                Some(status),
                "{} {start}",
                platform.target
            );
        });
    }
    for start in [
        "(count: u64) -> never { loop {} }",
        "(stack: *const u64, count: u64) -> never { loop {} }",
        "() -> bool { return true; }",
    ] {
        for platform in &PLATFORMS {
            let error = refusal(platform, &module(start));
            assert!(error.contains("`_start`"), "{start}: {error}");
        }
    }
    let handler = "module m;\n@interrupt @no_mangle\npub unsafe fn _start() -> void { }\n";
    for platform in &PLATFORMS {
        let error = refusal(platform, handler);
        assert!(error.contains("interrupt"), "{error}");
    }
}

/// The exit system call would end only the thread that returns.
#[test]
fn returning_from_start_ends_every_thread() {
    let source = "module m;\n@no_mangle\npub unsafe fn _start() -> u64 { return 5; }\n";
    for platform in &PLATFORMS {
        let directory = tempfile::tempdir().unwrap();
        let path = |name: &str| directory.path().join(name);
        fs::write(path("input.oc"), source).unwrap();
        let compiled = compile(platform, &[path("input.oc")], &path("program"), &[]);
        assert!(compiled.status.success(), "{compiled:?}");
        let image = fs::read(path("program")).unwrap();
        let mut found = image.windows(platform.exit_group.len());
        assert!(
            found.any(|bytes| bytes == platform.exit_group),
            "{}",
            platform.target
        );
    }
}

/// The kernel leaves the stack 16-byte aligned, and a function of each ABI has
/// to find it the way a call would have left it.
#[test]
fn an_aligned_local_of_start_is_aligned() {
    let source = "module m;\n@align(16) struct Pair { a: u64, b: u64 }\n@no_mangle\n\
         pub unsafe fn _start() -> u64 {\n    let mut pair: Pair = Pair { a: 1, b: 2 };\n\
         pair.a = pair.b;\n    return ((&pair) as u64) & 15;\n}\n";
    run_inline(source, &[], |platform, run| {
        assert_eq!(run.status.code(), Some(0), "{}", platform.target);
    });
}

#[test]
fn a_naked_start_receives_the_process_as_the_kernel_leaves_it() {
    let module =
        |start: &str| format!("module m;\n@naked @no_mangle\npub unsafe fn _start{start}\n");
    for platform in &PLATFORMS {
        let directory = tempfile::tempdir().unwrap();
        let input = directory.path().join("input.oc");
        let start = format!("() -> void {{ {} }}", platform.naked_start);
        fs::write(&input, module(&start)).unwrap();
        if let Some(run) = build_and_run(platform, &[input], &["one", "two"]) {
            assert_eq!(run.status.code(), Some(3), "{}", platform.target);
        }
        // Without a compiled frame there is nothing to pass an argument to.
        let start = "(stack: *const u64) -> void { asm!(\"nop\"); }";
        let error = refusal(platform, &module(start));
        assert!(error.contains("@naked `_start`"), "{error}");
    }
}

#[test]
fn a_failed_bounds_check_stops_the_process() {
    let source = "module m;\nstatic TABLE: [u64; 4] = [1, 2, 3, 4];\n@no_mangle\n\
         pub unsafe fn _start(stack: *const u64) -> u64 { return TABLE[stack[0] as usize]; }\n";
    run_inline(source, &["1", "2"], |platform, run| {
        assert_eq!(run.status.code(), Some(4), "{}", platform.target);
    });
    run_inline(source, &["1", "2", "3"], |platform, run| {
        assert_eq!(
            run.status.signal(),
            Some(platform.trap),
            "{}",
            platform.target
        );
    });
}

/// What `_start` cannot reach is not stored, and may use operations or symbols
/// that an executable could not have.
#[test]
fn only_the_dependency_closure_is_emitted() {
    let source = "module m;\nextern \"C\" fn elsewhere() -> u64;\n\
         static UNUSED: [u8; 8] = b\"-UNUSED-\";\n@used static RETAINED: [u8; 10] = b\"-RETAINED-\";\n\
         static mut SPACE: [u64; 131072] = [0; 131072];\n\
         unsafe fn unused() -> u64 { halt(); return elsewhere() + UNUSED[0] as u64; }\n\
         @no_mangle\npub unsafe fn _start() -> u64 {\n    SPACE[131071] = 9;\n\
         return SPACE[0] + SPACE[131071];\n}\n";
    run_inline(source, &[], |platform, run| {
        assert_eq!(run.status.code(), Some(9), "{}", platform.target);
    });
    let directory = tempfile::tempdir().unwrap();
    let (input, output) = (directory.path().join("in.oc"), directory.path().join("out"));
    fs::write(&input, source).unwrap();
    for platform in &PLATFORMS {
        let compiled = compile(platform, std::slice::from_ref(&input), &output, &[]);
        assert!(compiled.status.success(), "{compiled:?}");
        let image = fs::read(&output).unwrap();
        let holds = |text: &[u8]| image.windows(text.len()).any(|bytes| bytes == text);
        assert!(
            holds(b"-RETAINED-") && !holds(b"-UNUSED-"),
            "{}",
            platform.target
        );
        // A megabyte of zeros is mapped, not stored.
        assert!(image.len() < 4096, "{}: {}", platform.target, image.len());
    }
}

#[test]
fn serialized_mir_compiles_to_the_same_executable_as_its_source() {
    for platform in &PLATFORMS {
        let directory = tempfile::tempdir().unwrap();
        let path = |name: &str| directory.path().join(name);
        let sources = program(platform, &["io.oc", "data.oc"]);
        let written = Command::new(env!("CARGO_BIN_EXE_ocorec"))
            .args(&sources)
            .args(["--target", platform.target, "--emit", "mir-file", "-o"])
            .arg(path("program.mir.json"))
            .output()
            .unwrap();
        assert!(written.status.success(), "{written:?}");
        let extra = ["--input-kind", "ocore-mir"];
        let document = [path("program.mir.json")];
        let compiled = compile(platform, &document, &path("from-mir"), &extra);
        assert!(compiled.status.success(), "{compiled:?}");
        let compiled = compile(platform, &sources, &path("from-source"), &[]);
        assert!(compiled.status.success(), "{compiled:?}");
        let (from_mir, from_source) = (fs::read(path("from-mir")), fs::read(path("from-source")));
        assert_eq!(
            from_mir.unwrap(),
            from_source.unwrap(),
            "{}",
            platform.target
        );
    }
}

#[test]
fn repeated_compilation_in_other_directories_is_byte_identical() {
    for platform in &PLATFORMS {
        // Asking for the assembly as well does not change the executable.
        let images = [&[][..], &[], &["--keep-asm"]].map(|extra| {
            let directory = tempfile::tempdir().unwrap();
            let output = directory.path().join("program");
            let sources = program(platform, &["io.oc", "data.oc"]);
            let compiled = compile(platform, &sources, &output, extra);
            assert!(compiled.status.success(), "{compiled:?}");
            fs::read(output).unwrap()
        });
        assert!(images.windows(2).all(|pair| pair[0] == pair[1]));
    }
}

/// Compile inline source that must be refused; the destination, which already
/// holds unrelated bytes, must survive untouched.
fn refusal(platform: &Platform, source: &str) -> String {
    let directory = tempfile::tempdir().unwrap();
    let input = directory.path().join("input.oc");
    let output = directory.path().join("existing");
    fs::write(&input, source).unwrap();
    fs::write(&output, "previous artifact").unwrap();
    let compiled = compile(platform, &[input], &output, &[]);
    assert_eq!(compiled.status.code(), Some(1), "{compiled:?}");
    assert_eq!(fs::read(&output).unwrap(), b"previous artifact");
    String::from_utf8(compiled.stderr).unwrap()
}

#[test]
fn unsupported_operations_are_refused_by_name() {
    let start = |body: &str| {
        format!("module m;\n@no_mangle\npub unsafe fn _start() -> never {{ {body} loop {{}} }}\n")
    };
    for platform in &PLATFORMS {
        let error = refusal(platform, &start("halt();"));
        assert!(error.contains(platform.halt), "{error}");
        // Inline assembly goes through the same encoder as everything else.
        let error = refusal(platform, &start("asm!(\"frobnicate\");"));
        assert!(error.contains("frobnicate"), "{error}");
        let error = refusal(platform, &start("asm!(\".pushsection .data\");"));
        assert!(error.contains(".pushsection"), "{error}");
        let error = refusal(
            platform,
            &format!(
                "{}@link_section(\".init_array\") @used static HOOK: u64 = 1;\n",
                start("")
            ),
        );
        assert!(error.contains(".init_array"), "{error}");
        let error = refusal(
            platform,
            &format!(
                "{}@link_section(\".rodata.count\") @no_mangle static mut COUNT: u64 = 1;\n",
                start("COUNT = COUNT + 1;")
            ),
        );
        assert!(error.contains("`COUNT` is mutable"), "{error}");
        // Code is executable and not writable, whatever its section says.
        let section = r#"@link_section(".text.mine,\"aw\"") @no_mangle"#;
        let error = refusal(platform, &start("").replace("@no_mangle", section));
        assert!(error.contains("unsupported section name"), "{error}");
    }
}

/// In a file of assembly a directive can move the lines after it to another
/// section, or hide them, and most of these once gave a wrong result. Here
/// they are refused, unless nothing reaches the function they are in. Then
/// they have no effect at all.
#[test]
fn inline_assembly_cannot_act_on_the_code_around_it() {
    let start = |template: &str| {
        format!(
            "module m;\n@no_mangle\npub unsafe fn _start() -> u64 {{ asm!(\"{template}\"); return 7; }}\n"
        )
    };
    for platform in &PLATFORMS {
        let directory = tempfile::tempdir().unwrap();
        let path = |name: &str| directory.path().join(name);
        let built = |source: &str| {
            fs::write(path("input.oc"), source).unwrap();
            let compiled = compile(platform, &[path("input.oc")], &path("program"), &[]);
            assert!(compiled.status.success(), "{source}: {compiled:?}");
            fs::read(path("program")).unwrap()
        };
        let alone = built(&start("nop"));
        for template in [
            r"nop\n.globl marker; nop",
            r#".section .rodata.k,\"a\"\nk: .byte 1\n.section .text.mine # code again\nnop"#,
            r"k: .section .rodata\n.byte 1\n.text\nnop",
            r"nop\n.text 1\nnop\n.text 0",
            r#".section .text.helper,\"ax\"\nhelper: nop\n.previous\nnop"#,
            r"1: 2: .macro m",
            r"nop; .macro m",
            r"/**/ .macro m",
            r"nop /*",
            r"x : .macro m",
            r#"\"x\": .macro m"#,
            r".if 0",
            r".rept 2",
            match platform.architecture {
                "aarch64" => r"nop // note",
                _ => r"nop # note",
            },
        ] {
            let error = refusal(platform, &start(template));
            assert!(error.contains("_start: inline assembly `"), "{error}");
            let unused = start(template).replace("_start", "unused");
            for (before, after) in [(&*unused, ""), ("module m;", &unused["module m;".len()..])] {
                let used = start("nop").replace("module m;", before) + after;
                assert_eq!(built(&used), alone, "{}: {used}", platform.target);
            }
        }
        let nop = match platform.architecture {
            "x86_64" => "0x90909090",
            "aarch64" => "0xd503201f",
            _ => "0x13",
        };
        fs::write(
            path("input.oc"),
            start(&format!(r"1: nop\n.balign 4\n.4byte {nop}")),
        )
        .unwrap();
        if let Some(run) = build_and_run(platform, &[path("input.oc")], &[]) {
            assert_eq!(run.status.code(), Some(7), "{}", platform.target);
        }
    }
}

#[test]
fn inline_assembly_reads_and_writes_the_registers_it_names() {
    for (platform, [a, b], instruction) in [
        (&PLATFORMS[0], ["rcx", "r8"], "sub rcx, r8"),
        (&PLATFORMS[1], ["x3", "x4"], "sub x3, x3, x4"),
        (&PLATFORMS[2], ["a4", "t3"], "sub a4, a4, t3"),
        // The same registers by their numbers.
        (&PLATFORMS[2], ["x14", "x28"], "sub x14, x14, x28"),
    ] {
        let directory = tempfile::tempdir().unwrap();
        let input = directory.path().join("input.oc");
        let source = format!(
            "module m;\n@no_mangle\npub unsafe fn _start() -> u64 {{\n    let mut value: u64 = 50;\n    let less: u64 = 8;\n    asm!(\"{instruction}\", inout(\"{a}\") value -> value, in(\"{b}\") less);\n    return value;\n}}\n"
        );
        fs::write(&input, source).unwrap();
        if let Some(run) = build_and_run(platform, &[input], &[]) {
            assert_eq!(run.status.code(), Some(42), "{instruction}");
        }
    }
}

#[test]
fn unresolved_symbols_and_a_missing_entry_are_refused_by_name() {
    for platform in &PLATFORMS {
        let missing = refusal(
            platform,
            "module m;\nextern \"C\" fn elsewhere() -> u64;\n@no_mangle\npub unsafe fn _start() -> u64 { return elsewhere(); }\n",
        );
        assert!(
            missing.contains("unresolved symbol 'elsewhere'"),
            "{missing}"
        );
        let entry = refusal(
            platform,
            "module m;\npub fn helper() -> u64 { return 1; }\n",
        );
        assert!(entry.contains("`_start`"), "{entry}");
    }
}

/// Registers and keywords, in small letters and in capitals. An executable is
/// linked without its names being read by anyone.
#[test]
fn a_symbol_can_have_the_name_of_a_register() {
    let source = r#"
module m;
@no_mangle static cs: u64 = 1;
@no_mangle static mut XMM7: [u64; 2] = [0, 2];
@no_mangle static offset: [fn(u64) -> u64; 2] = [rcx, RAX];
@no_mangle fn rcx(value: u64) -> u64 { return value + 4; }
@no_mangle fn RAX(value: u64) -> u64 { return value + 8; }
@no_mangle fn x0(value: u64) -> u64 { return value + 16; }
@no_mangle fn a0(value: u64) -> u64 { return value + 32; }
@no_mangle
pub unsafe fn _start() -> u64 { return a0(x0(offset[1](rcx(cs + XMM7[1])))); }
"#;
    run_inline(source, &[], |platform, run| {
        assert_eq!(run.status.code(), Some(63), "{}", platform.target);
    });
}

/// `2b` and `2f` find their label in the same function. A line of inline
/// assembly that no executable can hold may hide one, and nobody would notice
/// if it is in a function that nothing reaches.
#[test]
fn a_numeric_label_belongs_to_its_function() {
    for platform in &PLATFORMS {
        let (jump, seven) = match platform.architecture {
            "x86_64" => ("jmp", "mov eax, 7"),
            "aarch64" => ("b", "mov x0, #7"),
            _ => ("j", "li a0, 7"),
        };
        let program = |hidden: &str, answer: &str| {
            let functions = [
                ("first", "2: ret"),
                ("unused", hidden),
                ("answer", answer),
                ("last", "2: ret"),
            ]
            .map(|(name, body)| {
                let body = body.replace("JUMP", jump).replace("SEVEN", seven);
                format!("@naked @no_mangle unsafe fn {name}() -> u64 {{ asm!(\"{body}\"); loop {{}} }}\n")
            });
            format!(
                "module m;\n{}@no_mangle\npub unsafe fn _start() -> u64 {{ return answer(); }}\n",
                functions.concat()
            )
        };
        for hidden in [
            r"2: ret",
            r"1: 2: ret",
            r"2 : ret",
            r"nop; 2: ret",
            r"/* x */ 2: ret",
            r".macro lab n\n\\n: ret\n.endm\nlab 2",
        ] {
            for answer in ["JUMP 2b", "JUMP 2f"] {
                let error = refusal(platform, &program(hidden, answer));
                assert!(error.contains("numeric label 2"), "{hidden}: {error}");
            }
        }
        let directory = tempfile::tempdir().unwrap();
        let input = directory.path().join("input.oc");
        for inside in [
            r"JUMP 3f\n2: SEVEN\nret\n3: JUMP 2b",
            r"JUMP .Lthere\nJUMP first\n.Lthere: SEVEN\nret",
        ] {
            fs::write(&input, program("2: ret", inside)).unwrap();
            if let Some(run) = build_and_run(platform, std::slice::from_ref(&input), &[]) {
                assert_eq!(run.status.code(), Some(7), "{}", platform.target);
            }
        }
    }
}

/// The names that the compiler gives to labels of its own mean nothing in
/// inline assembly.
#[test]
fn inline_assembly_cannot_name_the_labels_of_the_linker() {
    for platform in &PLATFORMS {
        let jump = match platform.architecture {
            "x86_64" => "jmp",
            "aarch64" => "b",
            _ => "j",
        };
        for name in [
            ".Lnumeric_1_1",
            ".L_ocore_process_entry",
            "1:1:1",
            "process entry",
        ] {
            let source = format!("module m;\n@no_mangle\npub unsafe fn _start() -> u64 {{ asm!(\"1: {jump} {name}\"); return 7; }}\n");
            let error = refusal(platform, &source);
            assert!(
                error.contains("unresolved symbol") || error.contains("inline assembly"),
                "{name}: {error}"
            );
        }
    }
}

/// A compilation that fails writes nothing. One that succeeds writes two
/// separate files, even where one name led to the other before.
#[test]
fn a_failed_compilation_leaves_every_file_as_it_was() {
    let (good, bad) = (
        "module m;\n@no_mangle\npub unsafe fn _start() -> u64 { return 7; }\n",
        "module m;\nextern \"C\" fn elsewhere() -> u64;\n@no_mangle\npub unsafe fn _start() -> u64 { return elsewhere(); }\n",
    );
    for platform in &PLATFORMS {
        for link in ["none", "soft", "hard", "ahead"] {
            let directory = tempfile::tempdir().unwrap();
            let path = |name: &str| directory.path().join(name);
            let keep = |source: &str, output: &Path| {
                fs::write(path("input.oc"), source).unwrap();
                compile(platform, &[path("input.oc")], output, &["--keep-asm"])
            };
            fs::write(path("program"), "previous").unwrap();
            match link {
                "soft" => symlink("program", path("program.s")).unwrap(),
                "hard" => fs::hard_link(path("program"), path("program.s")).unwrap(),
                "ahead" => {
                    // Leads nowhere until the assembly is written.
                    fs::remove_file(path("program")).unwrap();
                    symlink("program.s", path("program")).unwrap();
                    assert!(!keep(good, &path("program")).status.success());
                    assert!(!path("program.s").exists());
                    continue;
                }
                _ => fs::write(path("program.s"), "previous").unwrap(),
            }
            let failed = keep(bad, &path("program"));
            assert!(!failed.status.success(), "{failed:?}");
            assert_eq!(fs::read(path("program")).unwrap(), b"previous", "{link}");
            assert_eq!(fs::read(path("program.s")).unwrap(), b"previous", "{link}");
            let failed = Command::new(env!("CARGO_BIN_EXE_ocorec"))
                .arg(path("input.oc"))
                .args(["--target", platform.target, "--emit", "exe", "-o"])
                .arg(path("new/program"))
                .output()
                .unwrap();
            assert!(!failed.status.success(), "{failed:?}");
            assert!(!path("new").exists(), "a directory for nothing");

            let done = keep(good, &path("program"));
            if link != "none" {
                // One of the two files would replace the other.
                assert!(!done.status.success(), "{done:?}");
                assert_eq!(fs::read(path("program")).unwrap(), b"previous");
                continue;
            }
            assert!(done.status.success(), "{done:?}");
            assert_standalone_elf(&fs::read(path("program")).unwrap(), platform.machine);
            let assembly = fs::read_to_string(path("program.s")).unwrap();
            assert!(assembly.contains("_start:"));
            for name in ["program.s", "program.S"] {
                assert!(!keep(good, &path(name)).status.success(), "one name");
            }
        }
    }
}

/// A limit of zero bytes per file stands for a full disk.
#[test]
fn a_failed_write_leaves_nothing_behind() {
    let source = "module m;\n@no_mangle\npub unsafe fn _start() -> u64 { return 7; }\n";
    let directory = tempfile::tempdir().unwrap();
    let path = |name: &str| directory.path().join(name);
    fs::write(path("input.oc"), source).unwrap();
    fs::write(path("program"), "previous").unwrap();
    let limited = "trap '' XFSZ; ulimit -f 0; exec \"$0\" \"$@\"";
    let compiled = Command::new("sh")
        .args(["-c", limited, env!("CARGO_BIN_EXE_ocorec")])
        .arg(path("input.oc"))
        .args(["--emit", "exe", "-o"])
        .arg(path("program"))
        .output()
        .unwrap();
    let error = String::from_utf8(compiled.stderr).unwrap();
    assert!(error.contains("failed to write"), "{error}");
    assert_eq!(fs::read(path("program")).unwrap(), b"previous");
    assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 2);
}

/// As a shell would redirect into it. A name like /dev/stdout must stay one.
#[test]
fn an_output_link_is_followed_and_stays_a_link() {
    let source = "module m;\n@no_mangle\npub unsafe fn _start() -> u64 { return 7; }\n";
    for platform in &PLATFORMS {
        let directory = tempfile::tempdir().unwrap();
        let path = |name: &str| directory.path().join(name);
        fs::write(path("input.oc"), source).unwrap();
        fs::create_dir(path("elsewhere")).unwrap();
        for (link, target) in [
            ("file", "elsewhere/file"),
            ("new", "elsewhere/new"),
            ("stdout", "/proc/self/fd/1"),
            ("loop", "loop"),
        ] {
            if link == "file" {
                fs::write(path(target), "previous").unwrap();
            }
            symlink(target, path(link)).unwrap();
            let compiled = Command::new(env!("CARGO_BIN_EXE_ocorec"))
                .arg(path("input.oc"))
                .args(["--target", platform.target, "--emit", "exe", "-o"])
                .arg(path(link))
                .stdout(fs::File::create(path("elsewhere/stdout")).unwrap())
                .output()
                .unwrap();
            assert_eq!(compiled.status.success(), link != "loop", "{compiled:?}");
            assert_eq!(fs::read_link(path(link)).unwrap(), Path::new(target));
            if link != "loop" {
                let written = path("elsewhere").join(link);
                assert_standalone_elf(&fs::read(&written).unwrap(), platform.machine);
                let mode = fs::metadata(written).unwrap().permissions().mode();
                assert_ne!(mode & 0o100, 0, "{link} is not executable");
            }
        }
    }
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
    for platform in &PLATFORMS {
        for output in [&input, &soft, &hard] {
            let sources = [fixture(platform.numbers), input.clone()];
            let compiled = compile(platform, &sources, output, &[]);
            assert!(!compiled.status.success(), "{compiled:?}");
            assert_eq!(fs::read(&input).unwrap(), source);
        }
        // The retained assembly would take the input's name.
        let named = directory.path().join("program.s");
        fs::copy(&input, &named).unwrap();
        let sources = [fixture(platform.numbers), named.clone()];
        let output = directory.path().join("program");
        let compiled = compile(platform, &sources, &output, &["--keep-asm"]);
        assert!(!compiled.status.success(), "{compiled:?}");
        assert_eq!(fs::read(&named).unwrap(), source);
    }
}
