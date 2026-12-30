//! A serial link that repairs what it can, says so, and keeps going.
//!
//! The modules under test are O-core sources. A small O-core program, the
//! probe, is compiled together with them into a standalone executable and
//! answers one request at a time over its standard input and output.
//!
//! Expected values come from this file: its own checksums, its own framing and
//! its own arithmetic. The host's own ISA runs natively. For the other two,
//! OCORE_TEST_QEMU_AARCH64 and OCORE_TEST_QEMU_RISCV64 name a program that
//! runs an executable for that ISA, as in `ocore_native_exe.rs`.
#![cfg(target_os = "linux")]

use std::collections::HashMap;
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

struct Platform {
    architecture: &'static str,
    target: &'static str,
    /// The fixture that holds this platform's system call numbers.
    numbers: &'static str,
    /// Names the program that runs this platform's executables elsewhere.
    emulator: &'static str,
}

const PLATFORMS: [Platform; 3] = [
    Platform {
        architecture: "x86_64",
        target: "x86_64-unknown-none",
        numbers: "linux_x86_64.oc",
        emulator: "OCORE_TEST_QEMU_X86_64",
    },
    Platform {
        architecture: "aarch64",
        target: "aarch64-unknown-none",
        numbers: "linux_generic.oc",
        emulator: "OCORE_TEST_QEMU_AARCH64",
    },
    Platform {
        architecture: "riscv64",
        target: "riscv64-unknown-none",
        numbers: "linux_generic.oc",
        emulator: "OCORE_TEST_QEMU_RISCV64",
    },
];

const MODULES: [&str; 4] = ["pox.oc", "pox_frame.oc", "pox_repair.oc", "pox_link.oc"];

impl Platform {
    /// Compile these fixtures for this platform, together with the modules.
    fn build(&self, name: &str, fixtures: &[&str], kind: &str) -> PathBuf {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let directory = Path::new(env!("CARGO_TARGET_TMPDIR")).join("ocore-pox-link");
        std::fs::create_dir_all(&directory).unwrap();
        let output = directory.join(format!("{name}-{}", self.architecture));
        let fixtures = fixtures
            .iter()
            .map(|file| root.join("tests/fixtures/ocore_pox_link").join(file));
        let built = Command::new(env!("CARGO_BIN_EXE_ocorec"))
            .args(MODULES.map(|module| root.join("ocore/runtime/common").join(module)))
            .args(fixtures)
            .args(["--target", self.target, "--emit", kind, "-o"])
            .arg(&output)
            .output()
            .expect("start ocorec");
        let errors = String::from_utf8_lossy(&built.stderr);
        assert!(built.status.success(), "{}: {errors}", self.target);
        output
    }

    /// How to start one of this platform's executables, if that is possible.
    fn start(&self, executable: &Path) -> Option<Command> {
        if self.architecture == std::env::consts::ARCH {
            return Some(Command::new(executable));
        }
        let Some(emulator) = std::env::var_os(self.emulator) else {
            eprintln!(
                "{}: built but NOT executed; {} is not set",
                self.target, self.emulator
            );
            return None;
        };
        let mut command = Command::new(emulator);
        command.arg(executable);
        Some(command)
    }
}

/// The probe, built once for every platform.
fn probes() -> &'static [PathBuf; 3] {
    static BUILT: OnceLock<[PathBuf; 3]> = OnceLock::new();
    BUILT.get_or_init(|| {
        PLATFORMS
            .each_ref()
            .map(|platform| platform.build("probe", &[platform.numbers, "probe.oc"], "exe"))
    })
}

struct Probe {
    process: Child,
    requests: Option<ChildStdin>,
    answers: ChildStdout,
}

/// How a damaged copy was read.
#[derive(Debug, PartialEq)]
struct Reading {
    outcome: u32,
    kind: u32,
    /// The nearest distance at which there could be another reading.
    rival: u32,
    /// In parts per billion.
    risk: u32,
    tries: u32,
    flips: Vec<usize>,
    wire: Vec<u8>,
}

const FOUND: u32 = 1;
const NOTHING: u32 = 2;

/// What a search may assume: one bit in `flip_in` arrives changed, and one
/// message in `other_in` is damaged in some other way.
#[derive(Clone, Copy)]
struct Search {
    numbers: [u32; 2],
    flip_in: u32,
    other_in: u32,
    walk: u32,
    slice: u32,
}

const SEARCH: Search = Search {
    numbers: [7, 7],
    flip_in: 1000,
    other_in: 1000,
    walk: 0,
    slice: u32::MAX,
};

impl Probe {
    /// Send every request without waiting, and collect the answers in order.
    fn ask_each(&mut self, operation: u8, payloads: &[Vec<u8>]) -> Vec<Vec<u8>> {
        let mut requests = Vec::new();
        for payload in payloads {
            requests.push(operation);
            requests.extend(u16::try_from(payload.len()).unwrap().to_le_bytes());
            requests.extend(payload);
        }
        let input = self.requests.as_mut().unwrap();
        let output = &mut self.answers;
        std::thread::scope(|scope| {
            scope.spawn(move || input.write_all(&requests).unwrap());
            let mut answers = std::io::BufReader::new(output);
            let mut next = || {
                let mut size = [0; 2];
                answers.read_exact(&mut size).unwrap();
                let mut answer = vec![0; usize::from(u16::from_le_bytes(size))];
                answers.read_exact(&mut answer).unwrap();
                answer
            };
            payloads.iter().map(|_| next()).collect()
        })
    }

    fn ask(&mut self, operation: u8, payload: &[u8]) -> Vec<u8> {
        self.ask_each(operation, &[payload.to_vec()]).remove(0)
    }

    fn repair_each(&mut self, damaged: &[Vec<u8>], search: Search) -> Vec<Reading> {
        let Search {
            numbers,
            flip_in,
            other_in,
            walk,
            slice,
        } = search;
        let head = [numbers[0], numbers[1], flip_in, other_in, walk, slice];
        let head = head.map(u32::to_le_bytes).concat();
        let payloads: Vec<_> = damaged
            .iter()
            .map(|got| [&head[..], got].concat())
            .collect();
        let answers = self.ask_each(5, &payloads);
        let reading = |answer: Vec<u8>| {
            let changed = word(&answer, 8) as usize;
            Reading {
                outcome: word(&answer, 0),
                kind: word(&answer, 4),
                rival: word(&answer, 12),
                risk: word(&answer, 16),
                tries: word(&answer, 20),
                flips: (0..changed)
                    .map(|i| word(&answer, 24 + 4 * i) as usize)
                    .collect(),
                wire: answer[24 + 4 * changed..].to_vec(),
            }
        };
        answers.into_iter().map(reading).collect()
    }

    fn encode(&mut self, body: &[u8]) -> Vec<u8> {
        self.ask(2, body)
    }

    fn decode(&mut self, wire: &[u8]) -> Vec<u8> {
        self.ask(3, wire)
    }

    /// The first byte of a message that could have been sent now, else 0.
    fn legible(&mut self, wire: &[u8], numbers: [u32; 2]) -> u32 {
        let mut payload = numbers.map(u32::to_le_bytes).concat();
        payload.extend(wire);
        word(&self.ask(4, &payload), 0)
    }
}

fn word(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
}

/// Run `check` against the modules as compiled for every ISA that can run.
fn on_every_platform(check: impl Fn(&mut Probe)) {
    for (platform, executable) in PLATFORMS.iter().zip(probes()) {
        let Some(mut command) = platform.start(executable) else {
            continue;
        };
        let mut process = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut probe = Probe {
            requests: process.stdin.take(),
            answers: process.stdout.take().unwrap(),
            process,
        };
        check(&mut probe);
        drop(probe.requests.take());
        assert!(
            probe.process.wait().unwrap().success(),
            "{}",
            platform.target
        );
    }
}

const CASTAGNOLI: u32 = 0x82f6_3b78;
const ETHERNET: u32 = 0xedb8_8320;

fn crc(data: &[u8], polynomial: u32) -> u32 {
    let mut state = !0u32;
    for byte in data {
        state ^= u32::from(*byte);
        for _ in 0..8 {
            let carry = state & 1;
            state >>= 1;
            state ^= carry * polynomial;
        }
    }
    !state
}

/// What a body must look like on the wire, without the zero byte at each end.
fn frame(body: &[u8]) -> Vec<u8> {
    let mut wire = Vec::new();
    for run in body.split(|byte| *byte == 0) {
        let full = run.chunks_exact(254);
        let rest = full.remainder();
        for block in full {
            wire.push(255);
            wire.extend(block);
        }
        wire.push(rest.len() as u8 + 1);
        wire.extend(rest);
    }
    let check = crc(&wire, CASTAGNOLI);
    wire.extend((0..5).map(|group| 0x80 | (check >> (7 * group) & 0x7f) as u8));
    wire
}

/// The body of an ordinary message.
fn message(number: u32, content: &[u8]) -> Vec<u8> {
    let mut body = vec![1];
    body.extend(number.to_le_bytes());
    body.extend(content);
    body
}

fn flip(wire: &mut [u8], bit: usize) {
    wire[bit / 8] ^= 1 << (bit % 8);
}

/// A small generator, so that every run damages the same bits.
struct Dice(u64);

impl Dice {
    fn roll(&mut self, sides: usize) -> usize {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut mixed = (self.0 ^ self.0 >> 30).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        mixed = (mixed ^ mixed >> 27).wrapping_mul(0x94d0_49bb_1331_11eb);
        ((mixed ^ mixed >> 31) % sides as u64) as usize
    }

    /// `count` different bits of `wire` that can change without leaving a zero
    /// byte, which would end the message early.
    fn flips(&mut self, wire: &[u8], count: usize) -> Vec<usize> {
        loop {
            let mut bits: Vec<_> = (0..count).map(|_| self.roll(8 * wire.len())).collect();
            bits.sort_unstable();
            bits.dedup();
            if bits.len() == count && !damaged(wire, &bits).contains(&0) {
                return bits;
            }
        }
    }
}

fn damaged(wire: &[u8], bits: &[usize]) -> Vec<u8> {
    let mut wire = wire.to_vec();
    for bit in bits {
        flip(&mut wire, *bit);
    }
    wire
}

#[test]
fn checksums_match_their_published_check_values() {
    assert_eq!(crc(b"123456789", CASTAGNOLI), 0xe306_9283);
    assert_eq!(crc(b"123456789", ETHERNET), 0xcbf4_3926);
    on_every_platform(|probe| {
        let answer = probe.ask(1, b"123456789");
        assert_eq!(word(&answer, 0), 0xe306_9283);
        assert_eq!(word(&answer, 4), 0xcbf4_3926);
    });
}

#[test]
fn a_message_travels_without_a_zero_byte_and_comes_back_whole() {
    let text = message(7, b"run test gic_timer 07");
    let hand_written = b"\x03\x01\x07\x01\x01\x16run test gic_timer 07";
    let mut bodies = vec![text.clone(), vec![0], vec![0; 9], b"\0a\0\0b\0".to_vec()];
    // Runs around the longest block, and the longest body.
    for length in [252, 253, 254, 255, 256, 312] {
        bodies.push((0..length).map(|i| (i % 255) as u8 + 1).collect());
        bodies.push((0..length).map(|i| (i % 256) as u8).collect());
    }
    on_every_platform(|probe| {
        assert_eq!(probe.encode(&text)[..27], hand_written[..]);
        for body in &bodies {
            let wire = probe.encode(body);
            assert_eq!(wire, frame(body), "{} bytes", body.len());
            assert!(!wire.contains(&0));
            assert_eq!(&probe.decode(&wire), body);
        }
        assert!(probe.encode(&[1; 313]).is_empty(), "a body that cannot fit");
        assert!(probe.encode(&[]).is_empty(), "a body with nothing in it");
    });
}

#[test]
fn only_a_message_that_could_have_been_sent_now_is_legible() {
    let good = frame(&message(7, b"run test gic_timer 07"));
    let question = b"\x04\x07\0\0\0";
    let receipt = b"\x02\x07\0\0\0\xaa\xbb\xcc\xdd";
    let yes = b"\x05\x07\0\0\0\xaa\xbb\xcc\xdd";
    let not_messages: [&[u8]; 11] = [
        &message(7, b""),
        &message(7, &[1; 241]),
        b"\x01\x07\0\0",
        b"\x07\x07\0\0\0hello",
        b"\x81\x07\0\0\0hello",
        b"\x42\x07\0\0\0",
        &[&question[..], b"x"].concat(),
        &receipt[..5],
        &[&receipt[..], b"x"].concat(),
        &yes[..8],
        &[&yes[..], b"x"].concat(),
    ];
    on_every_platform(|probe| {
        for numbers in [[7, 7], [1, 7], [7, 9], [0, u32::MAX]] {
            assert_eq!(probe.legible(&good, numbers), 1, "{numbers:?}");
        }
        for numbers in [[8, 20], [1, 6]] {
            assert_eq!(probe.legible(&good, numbers), 0, "{numbers:?}");
        }
        let mut one_shot = message(7, b"74.2 C");
        one_shot[0] |= 0x40;
        assert_eq!(probe.legible(&frame(&one_shot), [7, 7]), 0x41);
        // A risk takes up four bytes, and there has to be something behind it.
        for (length, first) in [(4, 0), (5, 0x21), (244, 0x21), (245, 0)] {
            let mut secondhand = message(7, &vec![9; length]);
            secondhand[0] |= 0x20;
            assert_eq!(
                probe.legible(&frame(&secondhand), [7, 7]),
                first,
                "{length}"
            );
        }
        // Answers to earlier messages keep their own numbers.
        assert_eq!(probe.legible(&frame(question), [90, 97]), 4);
        assert_eq!(probe.legible(&frame(receipt), [90, 97]), 2);
        assert_eq!(probe.legible(&frame(yes), [90, 97]), 5);
        // Whoever has received a hello, number 0, also says who it is.
        for (number, length, kind) in [(0, 4, 0), (0, 12, 2), (0, 11, 0), (7, 12, 0)] {
            let receipt = [&[2, number, 0, 0, 0][..], &vec![9; length]].concat();
            assert_eq!(probe.legible(&frame(&receipt), [90, 97]), kind);
        }
        // A report names up to eight changed bits, two bytes for each.
        for (length, kind) in [(3, 0), (4, 3), (5, 0), (6, 3), (20, 3), (22, 0)] {
            let report = [&[3, 7, 0, 0, 0][..], &vec![9; length]].concat();
            assert_eq!(probe.legible(&frame(&report), [90, 97]), kind, "{length}");
        }
        for body in not_messages {
            assert_eq!(probe.legible(&frame(body), [0, u32::MAX]), 0, "{body:?}");
        }
        for bit in 0..8 * good.len() {
            let mut wire = good.clone();
            flip(&mut wire, bit);
            assert_eq!(probe.legible(&wire, [7, 7]), 0, "bit {bit} flipped");
        }
        for at in 0..good.len() {
            let mut wire = good.clone();
            let lost = wire.remove(at);
            assert_eq!(probe.legible(&wire, [7, 7]), 0, "byte {at} lost");
            wire.splice(at..at, [lost, lost]);
            assert_eq!(probe.legible(&wire, [7, 7]), 0, "byte {at} doubled");
        }
        for length in 0..8 {
            assert_eq!(probe.legible(&good[..length], [7, 7]), 0);
        }
    });
}

#[test]
fn a_wire_copy_that_ends_in_the_middle_of_a_block_is_refused() {
    // The checksum is right in all of these. Their blocks are not.
    on_every_platform(|probe| {
        for blocks in [&b"\x05\x01\x07"[..], b"\x02\x01\x09\x07", &[255; 255]] {
            let mut wire = blocks.to_vec();
            let check = crc(&wire, CASTAGNOLI);
            wire.extend((0..5).map(|group| 0x80 | (check >> (7 * group) & 0x7f) as u8));
            assert!(probe.decode(&wire).is_empty(), "{blocks:?}");
            assert_eq!(probe.legible(&wire, [0, u32::MAX]), 0, "{blocks:?}");
        }
    });
}

#[test]
fn undoing_the_framing_writes_no_more_than_it_is_told_to() {
    on_every_platform(|probe| {
        for body in [
            vec![0; 9],
            b"no zero in here".to_vec(),
            b"a\0b\0\0c".to_vec(),
        ] {
            let wire = frame(&body);
            for limit in 0..=body.len() + 1 {
                let payload = [&(limit as u32).to_le_bytes()[..], &wire].concat();
                let mut expected = vec![0xaa; 400];
                let written = limit.min(body.len());
                expected[..written].copy_from_slice(&body[..written]);
                assert_eq!(probe.ask(7, &payload), expected, "{limit} of {body:?}");
            }
        }
    });
}

#[test]
fn a_wire_copy_with_a_zero_byte_in_it_is_no_message() {
    // No sender would leave one there, however well the checksum fits.
    let mut wire = frame(&message(7, b"hello"));
    let end = wire.len() - 5;
    wire[end - 2] = 0;
    let check = crc(&wire[..end], CASTAGNOLI);
    for (group, byte) in wire[end..].iter_mut().enumerate() {
        *byte = 0x80 | (check >> (7 * group) & 0x7f) as u8;
    }
    on_every_platform(|probe| {
        assert_eq!(probe.legible(&wire, [0, u32::MAX]), 0);
    });
}

/// What the search and the risk both rest on: legible messages of one length are
/// at least six bits apart, and always an even number.
#[test]
fn no_two_messages_are_closer_than_six_bits() {
    // How each bit of the longest message changes the checksum, last bit first,
    // and then the bits of the checksum itself.
    let mut effects = Vec::new();
    let mut effect = CASTAGNOLI;
    for _ in 0..8 * 315 {
        effects.push(effect);
        effect = (effect >> 1) ^ ((effect & 1) * CASTAGNOLI);
    }
    effects.extend((0..32).map(|bit| 1 << bit));
    // Two messages differ in bits whose effects cancel out. That takes an even
    // number of them, because each effect has an odd number of ones.
    assert!(effects.iter().all(|effect| effect.count_ones() % 2 == 1));
    // It takes more than four, because no two pairs have the same effect, and no
    // pair has none.
    let pairs = effects.iter().enumerate();
    let mut pairs: Vec<u32> = pairs
        .flat_map(|(i, a)| effects[..i].iter().map(move |b| a ^ b))
        .collect();
    pairs.sort_unstable();
    assert_eq!(pairs.len(), 2552 * 2551 / 2);
    assert!(pairs[0] != 0 && pairs.windows(2).all(|pair| pair[0] != pair[1]));
}

#[test]
fn a_message_with_one_or_two_changed_bits_is_always_read_as_it_was_sent() {
    let sent = frame(&message(7, b"run test gic_timer 07"));
    let bits = 8 * sent.len();
    let mut cases: Vec<Vec<usize>> = (0..bits).map(|bit| vec![bit]).collect();
    cases.extend((0..bits).flat_map(|a| (a + 1..bits).map(move |b| vec![a, b])));
    cases.retain(|flips| !damaged(&sent, flips).contains(&0));
    assert!(cases.len() > 30_000);
    let got: Vec<_> = cases.iter().map(|flips| damaged(&sent, flips)).collect();
    // Eight bits of the checksum never change, so they cannot be guessed wrong.
    let fixed = [7, 15, 23, 31, 36, 37, 38, 39].map(|bit| bits - 40 + bit);
    on_every_platform(|probe| {
        for (flips, read) in cases.iter().zip(probe.repair_each(&got, SEARCH)) {
            assert_eq!((read.outcome, read.kind), (FOUND, 1), "{flips:?}");
            assert_eq!((&read.flips, &read.wire), (flips, &sent));
            // Any other message is at least six bits from this one.
            let sure = flips.iter().filter(|flip| fixed.contains(flip)).count();
            assert_eq!(
                read.rival as usize,
                sure + 6 - (flips.len() - sure),
                "{flips:?}"
            );
        }
    });
}

#[test]
fn three_changed_bits_are_read_as_sent_or_not_at_all() {
    // Another legible message can be just as near, and then nothing tells the
    // two apart. That is rare for a short message and common for a long one,
    // which has millions of times as many neighbors.
    let cases: [(&[u8], usize, usize); 3] = [
        (b"run test gic_timer 07", 1500, 7),
        (b"ls", 1500, 7),
        (&[0x5a; 240], 12, 12),
    ];
    on_every_platform(|probe| {
        let mut dice = Dice(3);
        for (content, count, may_be_unread) in cases {
            let sent = frame(&message(7, content));
            let flips: Vec<_> = (0..count).map(|_| dice.flips(&sent, 3)).collect();
            let got: Vec<_> = flips.iter().map(|flips| damaged(&sent, flips)).collect();
            let mut unread = 0;
            for (flips, read) in flips.iter().zip(probe.repair_each(&got, SEARCH)) {
                if read.outcome == NOTHING {
                    unread += 1;
                } else {
                    assert_eq!((&read.flips, &read.wire), (flips, &sent));
                }
            }
            assert!(unread <= may_be_unread, "{unread} of {count} unread");
        }
    });
}

#[test]
fn a_copy_that_is_just_as_near_to_two_messages_is_not_read() {
    // Two messages that differ in six bits, and a copy in the middle.
    let sent = frame(&message(7, &[0x5a; 240]));
    let mut effects = vec![CASTAGNOLI];
    for _ in 1..8 * 200 {
        let effect = effects[effects.len() - 1];
        effects.push((effect >> 1) ^ ((effect & 1) * CASTAGNOLI));
    }
    let last = 8 * (sent.len() - 5) - 1;
    let (mut dice, mut seen) = (Dice(12), HashMap::new());
    let (one, two) = loop {
        let mut three = [0; 3].map(|_| dice.roll(effects.len()));
        three.sort_unstable();
        let change = three.iter().fold(0, |all, bit| all ^ effects[*bit]);
        let three = three.map(|bit| last - bit);
        match seen.insert(change, three) {
            Some(other) if other.iter().all(|bit| !three.contains(bit)) => break (other, three),
            _ => {}
        }
    };
    let other = damaged(&damaged(&sent, &one), &two);
    let copy = damaged(&sent, &one);
    assert!(!copy.contains(&0) && !other.contains(&0));
    on_every_platform(|probe| {
        assert_eq!(probe.legible(&other, [7, 7]), 1);
        let search = Search {
            walk: 100_000,
            ..SEARCH
        };
        assert_eq!(
            probe.repair_each(std::slice::from_ref(&copy), search)[0].outcome,
            NOTHING
        );
    });
}

#[test]
fn a_reading_changes_eight_bits_at_most() {
    let sent = frame(&message(7, b"ls"));
    let check = 8 * (sent.len() - 5);
    // Bits of the checksum that never change, and one that does.
    let fixed = [7, 15, 23, 31, 36, 37, 38, 39].map(|bit| check + bit);
    let eight = [&[50], &fixed[..7]].concat();
    let nine = [&[50], &fixed[..]].concat();
    let got = [damaged(&sent, &eight), damaged(&sent, &nine)];
    // On a line this bad, even nine would be likely enough.
    let search = Search {
        flip_in: 10,
        other_in: 1_000_000,
        ..SEARCH
    };
    on_every_platform(|probe| {
        let read = probe.repair_each(&got, search);
        assert_eq!((read[0].outcome, &read[0].flips), (FOUND, &eight));
        assert_eq!(read[1].outcome, NOTHING);
    });
}

/// The chance that a reading is wrong, worked out in floating point.
///
/// Legible messages of one length are at least six flips apart, and always an
/// even number, so the ones around a damaged copy sit at every second distance.
/// One word in 2^31 there is legible.
fn wrong(
    bits: u32,
    fixed: u32,
    flips: u32,
    ties: u32,
    complete: bool,
    flip_in: u32,
    other_in: u32,
) -> f64 {
    let flip = 1.0 / f64::from(flip_in);
    // How often one particular bit changes, for each time that it does not.
    let odds = flip / (1.0 - flip);
    let nearest = if complete {
        (flips + 2).max(6 - flips)
    } else {
        4 + flips % 2
    };
    // Far enough out for the sum to settle, even where every tenth bit changes.
    let mut further = 0.0;
    let mut expected = 1.0 / 2f64.powi(31) / odds.powi(flips as i32);
    for distance in 1..=bits {
        expected *= odds * f64::from(bits - distance + 1) / f64::from(distance);
        if distance >= nearest && (distance - nearest) % 2 == 0 {
            further += expected;
        }
    }
    // A message damaged some other way, that lands exactly here by luck.
    let as_flips = odds.powi((fixed + flips) as i32) * (1.0 - flip).powi(bits as i32);
    let luck = 1.0 / f64::from(other_in) / 2f64.powi(32) / as_flips;
    let doubt = f64::from(ties) + further + luck;
    doubt / (1.0 + doubt)
}

#[test]
fn the_risk_is_worked_out_and_is_never_zero() {
    // By hand, for one flip in 256 bits at one flip in 1,000: about one chance
    // in 3.3 billion, which still counts as one in a billion.
    assert!((wrong(256, 0, 1, 0, true, 1000, 1000) * 3.3e9 - 1.0).abs() < 0.02);
    let mut cases = Vec::new();
    for bits in [96, 256, 2552] {
        for (flip_in, other_in) in [
            (10, 10),
            (100, 1000),
            (1000, 1000),
            (1000, 1_000_000),
            (1_000_000, 100),
        ] {
            for (flips, complete) in [
                (1, true),
                (2, true),
                (3, true),
                (4, false),
                (5, false),
                (6, false),
            ] {
                for (fixed, ties) in [(0, 0), (0, 1), (0, 2), (2, 0)] {
                    cases.push((bits, fixed, flips, ties, complete, flip_in, other_in));
                }
            }
        }
    }
    let payloads: Vec<Vec<u8>> = cases
        .iter()
        .map(|&(bits, fixed, flips, ties, complete, flip_in, other_in)| {
            [
                bits,
                fixed,
                flips,
                ties,
                u32::from(complete),
                flip_in,
                other_in,
            ]
            .map(u32::to_le_bytes)
            .concat()
        })
        .collect();
    on_every_platform(|probe| {
        for (case, answer) in cases.iter().zip(probe.ask_each(6, &payloads)) {
            let &(bits, fixed, flips, ties, complete, flip_in, other_in) = case;
            let expected = 1e9 * wrong(bits, fixed, flips, ties, complete, flip_in, other_in);
            let risk = f64::from(word(&answer, 0));
            assert!(risk >= 1.0, "{case:?}");
            assert!(
                (risk - expected).abs() <= 2.0 + expected / 100.0,
                "{case:?}: {risk} for {expected}"
            );
        }
    });
}

#[test]
fn a_long_search_can_be_cut_into_slices_without_changing_its_answer() {
    let sent = frame(&message(7, b"run test gic_timer 07"));
    let short = frame(&message(7, b"ls"));
    on_every_platform(|probe| {
        let mut dice = Dice(4);
        let mut copies = |sent: &[u8], count, flips: fn(usize) -> usize| -> Vec<_> {
            let flips = (0..count).map(|i| dice.flips(sent, flips(i)));
            flips.map(|flips| damaged(sent, &flips)).collect()
        };
        // Up to three changed bits are found in order, and four by wandering.
        let orderly = copies(&sent, 60, |i| 1 + i % 3);
        let far = copies(&short, 6, |_| 4);
        let whole = Search {
            walk: 1_000_000,
            ..SEARCH
        };
        for (got, slices) in [(orderly, [1, 7, 1000]), (far, [7, 1000, 100_000])] {
            let expected = probe.repair_each(&got, whole);
            let found = expected.iter().filter(|read| read.outcome == FOUND);
            assert!(found.count() > got.len() / 2);
            for slice in slices {
                let read = probe.repair_each(&got, Search { slice, ..whole });
                assert_eq!(read, expected, "in slices of {slice}");
            }
        }
    });
}

#[test]
fn four_changed_bits_are_found_by_wandering_around_the_damaged_copy() {
    let sent = frame(&message(7, b"ls"));
    let check = 8 * (sent.len() - 5);
    let fixed = [7, 15, 23, 31, 36, 37, 38, 39].map(|bit| check + bit);
    on_every_platform(|probe| {
        // A flip of a bit that never changes gives itself away, and leaves fewer
        // to look for. These copies have none.
        let mut dice = Dice(5);
        let mut pick = |count| loop {
            let flips = dice.flips(&sent, count);
            if !flips.iter().any(|flip| fixed.contains(flip)) {
                break flips;
            }
        };
        let flips: Vec<_> = (0..30).map(|_| pick(4)).collect();
        let got: Vec<_> = flips.iter().map(|flips| damaged(&sent, flips)).collect();
        for read in probe.repair_each(&got, SEARCH) {
            assert_eq!(read.outcome, NOTHING, "it may not wander");
        }
        let search = Search {
            walk: 4_000_000,
            ..SEARCH
        };
        let expected = 1e9 * wrong(96, 0, 4, 0, false, 1000, 1000);
        let (mut right, mut tries) = (0, 0);
        for (flips, read) in flips.iter().zip(probe.repair_each(&got, search)) {
            tries += read.tries;
            if &read.flips == flips {
                right += 1;
                assert!(read.tries < search.walk, "it stops once it has found one");
                // It cannot rule out that another reading is just as near.
                assert_eq!(read.rival, 4);
                assert!((f64::from(read.risk) - expected).abs() < expected / 50.0);
            }
        }
        assert!(right >= 28, "{right} of 30");
        assert!(tries > 1_000_000, "{tries} for all of them");
        // What is not to be found is not looked for any longer than allowed.
        let far = damaged(&sent, &pick(12));
        let search = Search {
            slice: 100,
            walk: 5000,
            ..search
        };
        let read = probe.repair_each(&[far], search).remove(0);
        assert_eq!(read.outcome, NOTHING);
        assert!((5000..6000).contains(&read.tries), "{}", read.tries);
        // Where one bit in a million changes, four in one message are never the
        // likely story, so there is nothing to look for.
        let quiet = Search {
            flip_in: 1_000_000,
            slice: u32::MAX,
            walk: 4_000_000,
            ..search
        };
        for read in probe.repair_each(&got, quiet) {
            assert_eq!(read.outcome, NOTHING);
            assert!(read.tries < 1000, "{}", read.tries);
        }
    });
}

#[test]
fn five_changed_bits_are_found_on_a_line_that_is_that_bad() {
    let sent = frame(&message(7, b"ls"));
    on_every_platform(|probe| {
        let mut dice = Dice(13);
        let flips: Vec<_> = (0..4).map(|_| dice.flips(&sent, 5)).collect();
        let got: Vec<_> = flips.iter().map(|flips| damaged(&sent, flips)).collect();
        let search = Search {
            flip_in: 100,
            walk: 4_000_000,
            ..SEARCH
        };
        let read = probe.repair_each(&got, search);
        let right = flips
            .iter()
            .zip(&read)
            .filter(|(flips, read)| &&read.flips == flips);
        assert!(right.count() >= 2, "{read:?}");
    });
}

/// The record of every repair that anything still rests on. A set of repairs is
/// a word with one bit for each.
struct Ledger<'a>(&'a mut Probe);

const GO: u64 = 0;
const WAIT: u64 = 1;
const IMPASSE: u64 = 2;
const REDO: u64 = 3;

/// Whether anybody still has what was sent, and can say if a reading is right.
const CHECKABLE: bool = true;
const ONE_SHOT: bool = false;

impl<'a> Ledger<'a> {
    fn new(probe: &'a mut Probe) -> Self {
        probe.ask(20, &[]);
        Ledger(probe)
    }

    fn call<const N: usize>(&mut self, operation: u8, numbers: [u64; N]) -> Vec<u64> {
        let answer = self
            .0
            .ask(operation, &numbers.map(u64::to_le_bytes).concat());
        let number = |bytes: &[u8]| u64::from_le_bytes(bytes.try_into().unwrap());
        answer.chunks(8).map(number).collect()
    }

    /// Record a repair with this risk, in parts per billion.
    fn open(&mut self, source: u64, risk: u64, checkable: bool) -> u64 {
        self.call(21, [source, 2, 4, risk, u64::from(checkable)])[0]
    }

    fn risk(&mut self, set: u64) -> u64 {
        self.call(22, [set])[0]
    }

    fn judge(&mut self, set: u64, limit: u64) -> u64 {
        self.call(23, [set, limit])[0]
    }

    fn note(&mut self, result: u64, set: u64) -> bool {
        self.call(28, [result, set])[0] == 1
    }

    fn redo(&mut self) -> Vec<u64> {
        self.call(29, [])
    }
}

#[test]
fn a_repair_that_reaches_a_value_by_two_routes_is_counted_once() {
    on_every_platform(|probe| {
        let mut ledger = Ledger::new(probe);
        let coin = ledger.open(7, 500_000_000, CHECKABLE);
        let other = ledger.open(8, 500_000_000, CHECKABLE);
        let small = ledger.open(9, 300, CHECKABLE);
        assert_eq!([coin, other, small].map(u64::count_ones), [1; 3]);
        assert_eq!(ledger.risk(0), 0);
        assert_eq!(ledger.risk(coin), 500_000_000);
        // b = f(a), c = g(a), d = b + c: d rests on one repair, not on two.
        let (b, c) = (coin, coin);
        assert_eq!(ledger.risk(b | c), 500_000_000);
        assert_eq!(ledger.risk(coin | other), 750_000_000);
        assert_eq!(ledger.risk(coin | small), 500_000_150);
    });
}

#[test]
fn a_repair_is_never_recorded_as_certain() {
    on_every_platform(|probe| {
        let mut ledger = Ledger::new(probe);
        let sure = ledger.open(7, 0, CHECKABLE);
        assert_eq!((ledger.risk(sure), ledger.judge(sure, 0)), (1, WAIT));
        let hopeless = ledger.open(8, u64::MAX, CHECKABLE);
        assert_eq!(ledger.risk(hopeless), 1_000_000_000);
        assert_eq!(ledger.risk(sure | hopeless), 1_000_000_000);
    });
}

#[test]
fn each_use_decides_how_much_risk_it_accepts() {
    on_every_platform(|probe| {
        let mut ledger = Ledger::new(probe);
        let resendable = ledger.open(7, 300_000, CHECKABLE);
        let reading = ledger.open(8, 40_000, ONE_SHOT);
        let both = resendable | reading;
        let expected = [
            (0, 0, GO),
            (resendable, 0, WAIT),
            (resendable, 299_999, WAIT),
            (resendable, 300_000, GO),
            (reading, 39_999, IMPASSE),
            (reading, 40_000, GO),
            // Together 339,988. Once the first is checked, 40,000 are left.
            (both, 339_988, GO),
            (both, 339_987, WAIT),
            (both, 40_000, WAIT),
            (both, 39_999, IMPASSE),
        ];
        for (set, limit, outcome) in expected {
            assert_eq!(ledger.judge(set, limit), outcome, "{set:b} at {limit}");
        }
        // The other side is gone, so the first can no longer be checked either.
        ledger.call(26, [resendable]);
        assert_eq!(ledger.judge(resendable, 299_999), IMPASSE);
    });
}

#[test]
fn a_checked_value_is_pocked_and_carries_no_risk() {
    on_every_platform(|probe| {
        let mut ledger = Ledger::new(probe);
        let first = ledger.open(7, 300, CHECKABLE);
        let second = ledger.open(8, 5000, CHECKABLE);
        assert!(ledger.note(70, first) && ledger.note(78, first | second));
        ledger.call(24, [first]);
        assert_eq!((ledger.risk(first), ledger.judge(first, 0)), (0, GO));
        assert_eq!(ledger.risk(first | second), 5000);
        // Only what rests on the second can still have to be redone.
        ledger.call(25, [second]);
        assert_eq!(ledger.redo(), [78]);
    });
}

#[test]
fn a_wrong_repair_names_every_result_that_has_to_be_redone_and_no_other() {
    on_every_platform(|probe| {
        let mut ledger = Ledger::new(probe);
        let [a, b, c] = [7, 8, 9].map(|source| ledger.open(source, 300, CHECKABLE));
        for (result, set) in [(1, a), (2, b), (3, a | b), (4, c), (5, a | c)] {
            assert!(ledger.note(result, set));
        }
        assert!(ledger.redo().is_empty());
        ledger.call(25, [a]);
        assert_eq!(ledger.redo(), [1, 3, 5]);
        assert_eq!(ledger.risk(a), 1_000_000_000);
        assert_eq!(ledger.judge(a | b, 999_999_999), REDO);
        assert_eq!(ledger.judge(b, 300), GO);
        // Redone from the original, a result no longer rests on the repair.
        assert!(ledger.note(1, 0) && ledger.note(3, b) && ledger.note(5, c));
        assert!(ledger.redo().is_empty());
        ledger.call(25, [b]);
        assert_eq!(ledger.redo(), [2, 3]);
    });
}

#[test]
fn what_has_been_said_about_a_repair_is_final() {
    on_every_platform(|probe| {
        let mut ledger = Ledger::new(probe);
        let [right, wrong] = [7, 8].map(|source| ledger.open(source, 300, CHECKABLE));
        ledger.call(24, [right]);
        ledger.call(25, [wrong]);
        ledger.call(25, [right]);
        ledger.call(24, [wrong]);
        assert_eq!(ledger.judge(right, 0), GO);
        assert_eq!(ledger.judge(wrong, 999_999_999), REDO);
    });
}

#[test]
fn accepting_a_risk_lets_a_value_through_and_records_who_did() {
    on_every_platform(|probe| {
        let mut ledger = Ledger::new(probe);
        let reading = ledger.open(8, 40_000, ONE_SHOT);
        assert_eq!(ledger.judge(reading, 0), IMPASSE);
        assert_eq!(ledger.call(27, [reading, 0]), [0], "nobody is no one");
        assert_eq!(ledger.judge(reading, 0), IMPASSE);
        assert_eq!(ledger.call(27, [reading, 27]), [1]);
        assert_eq!(ledger.judge(reading, 0), GO);
        // It is still pox, with the risk it had.
        assert_eq!(ledger.risk(reading), 40_000);
        let index = u64::from(reading.trailing_zeros());
        assert_eq!(ledger.call(31, [index]), [8, 2, 4, 27]);
    });
}

#[test]
fn a_full_ledger_refuses_a_repair_before_it_loses_track_of_one() {
    on_every_platform(|probe| {
        let mut ledger = Ledger::new(probe);
        let sets: Vec<_> = (0..64).map(|i| ledger.open(i, 10, CHECKABLE)).collect();
        assert_eq!(sets.iter().fold(0, |all, set| all | set), u64::MAX);
        assert_eq!(ledger.open(64, 10, CHECKABLE), 0);
        // A checked one makes room. A wrong one does not until it is let go.
        ledger.call(25, [sets[3]]);
        assert_eq!(ledger.open(64, 10, CHECKABLE), 0);
        assert!(ledger.note(2, sets[7] | sets[8]));
        ledger.call(24, [sets[7]]);
        assert_eq!(ledger.open(64, 10, CHECKABLE), sets[7]);
        // Of two checked ones the older goes first, wherever it is.
        ledger.call(24, [sets[7] | sets[9]]);
        assert_eq!(ledger.open(65, 10, CHECKABLE), sets[9]);
        let wrong = ledger.open(66, 10, CHECKABLE);
        assert_eq!(wrong, sets[7]);
        // Whatever rested on the first one in this place is not its business.
        ledger.call(25, [wrong]);
        assert!(ledger.redo().is_empty());

        assert!(ledger.note(1, sets[3]));
        let released = ledger.call(30, [sets[3] | sets[4]]);
        assert_eq!(released, [0], "in use, and unchecked");
        assert!(ledger.note(1, 0));
        assert_eq!(ledger.call(30, [sets[3] | sets[4]]), [sets[3]]);
        assert_eq!(ledger.call(30, [sets[3]]), [0], "it is free already");
        assert_eq!(ledger.open(67, 10, CHECKABLE), sets[3]);
    });
}

#[test]
fn a_result_that_cannot_be_tracked_is_refused() {
    on_every_platform(|probe| {
        let mut ledger = Ledger::new(probe);
        let repair = ledger.open(7, 10, CHECKABLE);
        for result in 1..=128 {
            assert!(ledger.note(result, repair));
        }
        assert!(!ledger.note(129, repair));
        ledger.note(1, 0);
        assert!(!ledger.note(0, repair), "it has no name");
        assert!(ledger.note(129, 0), "it rests on nothing uncertain");
        assert!(ledger.note(128, repair), "it already has a place");
        ledger.call(24, [repair]);
        let next = ledger.open(8, 10, CHECKABLE);
        for result in 129..=256 {
            assert!(ledger.note(result, next));
        }
        // A ledger that is cleared has forgotten all of it.
        let mut ledger = Ledger::new(ledger.0);
        let repair = ledger.open(9, 10, CHECKABLE);
        ledger.call(25, [repair]);
        assert!(ledger.redo().is_empty());
        assert!(ledger.note(1, repair));
    });
}

/// Two ends of a serial line, with the test in the middle of it.
struct Line<'a> {
    probe: &'a mut Probe,
    now: u32,
}

/// The end that gives the orders, and the one that carries them out.
const MINI: u8 = 0;
const BOARD: u8 = 1;

/// How long an end waits for an answer before it sends something again.
const PATIENCE: u32 = 100;

const ARRIVED: u32 = 1;
const POCKED: u32 = 2;
const CORRECTED: u32 = 3;
const LOST: u32 = 4;
const STARTED: u32 = 5;
const FORGOTTEN: u32 = 6;
const SILENT: u32 = 7;
const REPAIRED: u32 = 8;
const MISREAD: u32 = 9;
const ABANDONED: u32 = 10;

#[derive(Clone, Debug, PartialEq)]
struct Event {
    kind: u32,
    number: u32,
    /// How many messages this is about, counting from `number`, or bits.
    count: u32,
    /// The repairs that the content rests on, and the risk that they add up to.
    set: u64,
    risk: u32,
    /// Repairs that have just turned out to be wrong.
    wrong: u64,
    content: Vec<u8>,
}

/// An event about a message that arrived as it was sent.
fn event(kind: u32, number: u32, content: &[u8]) -> Event {
    Event {
        kind,
        number,
        count: 1,
        set: 0,
        risk: 0,
        wrong: 0,
        content: content.to_vec(),
    }
}

/// The other end counts from one, and nothing was sent too late. `next` is the
/// number that this end would have given out next, zero if this is the first
/// that it hears of the other one.
fn started(next: u32) -> Event {
    Event {
        count: 0,
        ..event(STARTED, next, b"")
    }
}

impl<'a> Line<'a> {
    /// A line whose two ends have just said hello.
    fn new(probe: &'a mut Probe) -> Self {
        let mut line = Line { probe, now: 0 };
        line.start(MINI, 1);
        line.start(BOARD, 2);
        line.settle();
        for end in [MINI, BOARD] {
            let kinds: Vec<_> = line.events(end).iter().map(|event| event.kind).collect();
            assert_eq!(kinds, [STARTED]);
        }
        line
    }

    fn call(&mut self, operation: u8, end: u8, rest: &[u8]) -> Vec<u8> {
        self.probe.ask(operation, &[&[end], rest].concat())
    }

    fn start(&mut self, end: u8, session: u64) {
        let numbers = [PATIENCE, 4096].map(u32::to_le_bytes).concat();
        let numbers = [&session.to_le_bytes(), &numbers[..]].concat();
        assert_eq!(self.call(40, end, &numbers), [1, 0, 0, 0]);
        self.call(45, end, &self.now.to_le_bytes());
    }

    /// Send something that will be kept until it has arrived. Returns its
    /// number, or 0 if there is no room for it.
    fn send(&mut self, end: u8, content: &[u8]) -> u32 {
        self.send_resting_on(end, 0, content)
    }

    /// Send something that rests on the repairs in `set`.
    fn send_resting_on(&mut self, end: u8, set: u64, content: &[u8]) -> u32 {
        word(
            &self.call(41, end, &[&[0], &set.to_le_bytes()[..], content].concat()),
            0,
        )
    }

    /// Send something of which no copy is kept.
    fn send_once(&mut self, end: u8, content: &[u8]) -> u32 {
        word(
            &self.call(41, end, &[&[1], &[0u8; 8][..], content].concat()),
            0,
        )
    }

    /// Replace what message `number` says, because it rested on a wrong repair.
    fn amend(&mut self, end: u8, number: u32, set: u64, content: &[u8]) -> bool {
        let head = [&number.to_le_bytes()[..], &set.to_le_bytes()].concat();
        self.call(47, end, &[&head, content].concat()) == [1, 0, 0, 0]
    }

    /// The messages from `end` that rest on a wrong repair.
    fn messages_to_amend(&mut self, end: u8) -> Vec<u32> {
        let numbers = self.call(48, end, &[]);
        numbers.chunks(4).map(|number| word(number, 0)).collect()
    }

    /// Everything that `end` has to say now.
    fn say(&mut self, end: u8) -> Vec<Vec<u8>> {
        let said = self.call(43, end, &4000u32.to_le_bytes());
        assert!(said.is_empty() || said[0] == 0 && *said.last().unwrap() == 0);
        let frames = said
            .split(|byte| *byte == 0)
            .filter(|frame| !frame.is_empty());
        frames.map(<[u8]>::to_vec).collect()
    }

    /// The one thing that `end` has to say now.
    fn say_one(&mut self, end: u8) -> Vec<u8> {
        let mut said = self.say(end);
        assert_eq!(said.len(), 1, "{said:x?}");
        said.remove(0)
    }

    fn hear(&mut self, end: u8, frame: &[u8]) {
        self.call(42, end, &[&[0], frame, &[0]].concat());
    }

    /// Carry everything `end` has to say to the other end, unharmed.
    fn pass(&mut self, end: u8) -> usize {
        let said = self.say(end);
        for frame in &said {
            self.hear(1 - end, frame);
        }
        said.len()
    }

    /// Carry messages back and forth until neither end has anything to say.
    fn settle(&mut self) {
        for _ in 0..100 {
            if self.pass(MINI) + self.pass(BOARD) == 0 {
                return;
            }
        }
        panic!("the two ends never stopped talking");
    }

    fn wait(&mut self, time: u32) {
        self.now += time;
        for end in [MINI, BOARD] {
            self.call(45, end, &self.now.to_le_bytes());
        }
    }

    /// Search for up to `tries` more flips. True while there is more to try.
    fn work(&mut self, end: u8, tries: u32) -> bool {
        word(&self.call(44, end, &tries.to_le_bytes()), 0) == 1
    }

    fn events(&mut self, end: u8) -> Vec<Event> {
        let mut events = Vec::new();
        loop {
            let answer = self.call(46, end, &[]);
            if answer.is_empty() {
                return events;
            }
            events.push(Event {
                kind: word(&answer, 0),
                number: word(&answer, 4),
                set: u64::from_le_bytes(answer[8..16].try_into().unwrap()),
                risk: word(&answer, 16),
                count: word(&answer, 20),
                wrong: u64::from_le_bytes(answer[24..32].try_into().unwrap()),
                content: answer[32..].to_vec(),
            });
        }
    }

    fn event(&mut self, end: u8) -> Event {
        let mut events = self.events(end);
        assert_eq!(events.len(), 1, "{events:?}");
        events.remove(0)
    }

    /// The ledger in which `end` keeps its repairs.
    fn ledger(&mut self, end: u8) -> Ledger<'_> {
        self.probe.ask(19, &[1 + end]);
        Ledger(self.probe)
    }
}

/// Undoes `frame`, without looking at the checksum.
fn body(wire: &[u8]) -> Vec<u8> {
    let mut rest = &wire[..wire.len() - 5];
    let mut body = Vec::new();
    while let Some(&distance) = rest.first() {
        let (block, next) = rest.split_at(usize::from(distance));
        body.extend(&block[1..]);
        if distance != 255 && !next.is_empty() {
            body.push(0);
        }
        rest = next;
    }
    body
}

const ORDER: &[u8] = b"run test gic_timer 07";

#[test]
fn a_message_arrives_once_and_its_sender_can_let_it_go() {
    on_every_platform(|probe| {
        let mut line = Line::new(probe);
        assert_eq!(line.send(MINI, ORDER), 1);
        let sent = line.say_one(MINI);
        assert_eq!(sent, frame(&message(1, ORDER)));
        line.hear(BOARD, &sent);
        assert_eq!(line.event(BOARD), event(ARRIVED, 1, ORDER));
        assert_eq!(line.pass(BOARD), 1);
        line.wait(100 * PATIENCE);
        assert_eq!((line.pass(MINI), line.pass(BOARD)), (0, 0));
        assert!(line.events(MINI).is_empty() && line.events(BOARD).is_empty());
    });
}

#[test]
fn a_damaged_message_is_used_at_once_and_pocked_when_its_sender_says_yes() {
    on_every_platform(|probe| {
        let mut line = Line::new(probe);
        line.send(MINI, ORDER);
        let sent = line.say_one(MINI);
        // The "t" of "test" turns into a "4".
        let changed = sent.iter().position(|byte| *byte == b't').unwrap() * 8 + 6;
        let got = damaged(&sent, &[changed]);
        line.hear(BOARD, &got);

        // No answer has been sent yet, and the order can already be carried out.
        let arrived = line.event(BOARD);
        assert_eq!((arrived.kind, arrived.number), (ARRIVED, 1));
        assert_eq!(arrived.content, ORDER);
        assert_eq!((arrived.set.count_ones(), arrived.risk), (1, 1));

        // The sender is told how it was read and which bit that changed. It has
        // the message, so that also tells it what arrived.
        let report = line.say_one(BOARD);
        let fingerprint = crc(&sent, ETHERNET).to_le_bytes();
        let expected = [&[3, 1, 0, 0, 0], &fingerprint[..], &[changed as u8, 0]].concat();
        assert_eq!(body(&report), expected);
        line.hear(MINI, &report);
        assert_eq!(line.event(MINI), event(REPAIRED, 1, b""));
        let yes = line.say_one(MINI);
        assert_eq!(body(&yes), [&[5, 1, 0, 0, 0], &fingerprint[..]].concat());
        line.hear(BOARD, &yes);
        let pocked = Event {
            set: arrived.set,
            ..event(POCKED, 1, b"")
        };
        assert_eq!(line.event(BOARD), pocked);

        assert_eq!(line.pass(BOARD), 1);
        line.wait(100 * PATIENCE);
        assert_eq!((line.pass(MINI), line.pass(BOARD)), (0, 0));
    });
}

#[test]
fn a_wrong_reading_is_corrected_and_names_what_has_to_be_redone() {
    on_every_platform(|probe| {
        let mut line = Line::new(probe);
        line.send(MINI, ORDER);
        line.say_one(MINI);
        // So much changes on the way that another order is nearer.
        let nearest = frame(&message(1, b"run test gic_timer 01"));
        line.hear(BOARD, &damaged(&nearest, &[90]));
        let arrived = line.event(BOARD);
        assert_eq!(arrived.content, b"run test gic_timer 01");
        assert_eq!(arrived.risk, 1);
        assert!(line.ledger(BOARD).note(41, arrived.set));

        // The sender sees that the reading is wrong, and sends the order again.
        assert_eq!(line.pass(BOARD), 1);
        assert_eq!(line.event(MINI), event(MISREAD, 1, b""));
        assert_eq!(line.pass(MINI), 1);
        let corrected = line.event(BOARD);
        assert_eq!((corrected.kind, corrected.number), (CORRECTED, 1));
        assert_eq!(corrected.content, ORDER);
        assert_eq!((corrected.set, corrected.wrong), (0, arrived.set));
        let mut ledger = line.ledger(BOARD);
        assert_eq!(ledger.judge(arrived.set, 999_999_999), REDO);
        assert_eq!(ledger.redo(), [41]);
        line.settle();
        line.wait(100 * PATIENCE);
        assert_eq!((line.pass(MINI), line.pass(BOARD)), (0, 0));
    });
}

#[test]
fn an_unreadable_message_is_asked_for_again_at_once() {
    on_every_platform(|probe| {
        let mut line = Line::new(probe);
        line.send(MINI, ORDER);
        let sent = line.say_one(MINI);
        let got = damaged(&sent, &[9, 33, 70, 71, 100, 131, 170, 171, 204]);
        line.hear(BOARD, &got);
        assert!(line.events(BOARD).is_empty());
        // "Something came that I cannot read. I am waiting for number 1."
        let question = line.say_one(BOARD);
        assert_eq!(body(&question), [4, 1, 0, 0, 0]);
        line.hear(MINI, &question);
        let again = line.say_one(MINI);
        assert_eq!(again, sent);
        line.hear(BOARD, &again);
        assert_eq!(line.event(BOARD), event(ARRIVED, 1, ORDER));
    });
}

/// Three changed bits of ORDER's message that take thousands of tries to find.
const DEEP: [usize; 3] = [100, 150, 200];

#[test]
fn the_search_and_the_second_copy_race_and_the_first_of_them_is_used() {
    on_every_platform(|probe| {
        for search_wins in [true, false] {
            let mut line = Line::new(probe);
            line.send(MINI, ORDER);
            let sent = line.say_one(MINI);
            line.hear(BOARD, &damaged(&sent, &DEEP));
            // Nothing can be read on the spot, so the message is asked for at
            // once, and the search goes on in the meantime.
            assert!(line.events(BOARD).is_empty());
            assert_eq!(line.pass(BOARD), 1);
            let again = line.say_one(MINI);
            assert_eq!(again, sent);
            if search_wins {
                while line.work(BOARD, 1000) {}
                let arrived = line.event(BOARD);
                assert_eq!((arrived.kind, &arrived.content[..]), (ARRIVED, ORDER));
                assert!((200_000..600_000).contains(&arrived.risk), "{arrived:?}");
                line.hear(BOARD, &again);
                let pocked = Event {
                    set: arrived.set,
                    ..event(POCKED, 1, b"")
                };
                assert_eq!(line.event(BOARD), pocked);
            } else {
                line.hear(BOARD, &again);
                assert_eq!(line.event(BOARD), event(ARRIVED, 1, ORDER));
                assert!(!line.work(BOARD, 1), "there is nothing left to search for");
            }
            line.settle();
            assert!(line.events(BOARD).is_empty());
        }
    });
}

#[test]
fn nobody_can_confirm_a_message_of_which_no_copy_was_kept() {
    on_every_platform(|probe| {
        let mut line = Line::new(probe);
        assert_eq!(line.send_once(MINI, b"74.2 C"), 1);
        let sent = line.say_one(MINI);
        line.hear(BOARD, &sent);
        assert_eq!(line.event(BOARD), event(ARRIVED, 1, b"74.2 C"));
        assert_eq!(line.pass(BOARD), 0, "its sender waits for nothing");

        line.send_once(MINI, b"74.6 C");
        let got = damaged(&line.say_one(MINI), &[30, 77]);
        line.hear(BOARD, &got);
        let arrived = line.event(BOARD);
        assert_eq!(
            (arrived.kind, &arrived.content[..]),
            (ARRIVED, &b"74.6 C"[..])
        );
        assert!((200..600).contains(&arrived.risk), "{arrived:?}");
        assert_eq!(line.ledger(BOARD).judge(arrived.set, 1000), GO);
        assert_eq!(line.ledger(BOARD).judge(arrived.set, 100), IMPASSE);
        // Its sender is told, once, and has nothing to say to that.
        assert_eq!((line.pass(BOARD), line.pass(MINI)), (1, 0));
        line.wait(100 * PATIENCE);
        assert_eq!((line.pass(BOARD), line.pass(MINI)), (0, 0));
        assert!(line.events(BOARD).is_empty());
    });
}

#[test]
fn a_message_that_nobody_can_bring_back_is_reported_lost() {
    on_every_platform(|probe| {
        let mut line = Line::new(probe);
        // Three messages that vanish, and one that is only damaged badly.
        for content in [b"1", b"2", b"3"] {
            line.send_once(MINI, content);
            line.say_one(MINI);
        }
        line.send_once(MINI, ORDER);
        let sent = line.say_one(MINI);
        line.hear(BOARD, &damaged(&sent, &[104, 154, 204]));
        assert_eq!((line.pass(BOARD), line.pass(MINI)), (1, 0));
        line.send(MINI, b"next");
        line.pass(MINI);
        let lost = Event {
            count: 4,
            ..event(LOST, 1, b"")
        };
        assert_eq!(line.events(BOARD), [lost, event(ARRIVED, 5, b"next")]);
        // Nobody else can help with the fourth, so the search for it went on.
        while line.work(BOARD, 1000) {}
        let late = line.event(BOARD);
        assert_eq!(
            (late.kind, late.number, &late.content[..]),
            (ARRIVED, 4, ORDER)
        );
        assert_eq!(line.ledger(BOARD).judge(late.set, 0), IMPASSE);
        line.settle();
        // More can vanish than an end remembers one by one.
        for _ in 0..40 {
            line.send_once(MINI, b"x");
            line.say_one(MINI);
        }
        line.settle();
        line.send(MINI, b"last");
        line.pass(MINI);
        let lost = Event {
            count: 40,
            ..event(LOST, 6, b"")
        };
        assert_eq!(line.events(BOARD), [lost, event(ARRIVED, 46, b"last")]);
    });
}

#[test]
fn a_copy_from_long_ago_is_not_taken_for_a_new_message() {
    on_every_platform(|probe| {
        let mut line = Line::new(probe);
        line.send(MINI, ORDER);
        let first = line.say_one(MINI);
        line.hear(BOARD, &first);
        line.settle();
        // Message 17 would have taken the place of the first, but gets lost.
        for number in 2..=18 {
            line.events(BOARD);
            assert_eq!(line.send_once(MINI, b"x"), number);
            let sent = line.say_one(MINI);
            if number != 17 {
                line.hear(BOARD, &sent);
            }
        }
        let lost = line.events(BOARD).remove(0);
        assert_eq!((lost.kind, lost.number), (LOST, 17));
        line.hear(BOARD, &first);
        assert!(line.events(BOARD).is_empty());
    });
}

/// Let both ends talk, with time going by, and lose what `lose` says.
fn converse(line: &mut Line, mut lose: impl FnMut(usize) -> bool) {
    let mut count = 0;
    let mut quiet = 0;
    while quiet < 20 {
        quiet += 1;
        for end in [MINI, BOARD] {
            for frame in line.say(end) {
                quiet = 0;
                if !lose(count) {
                    line.hear(1 - end, &frame);
                }
                count += 1;
            }
        }
        line.wait(PATIENCE);
        assert!(count < 200, "the two ends never stopped talking");
    }
}

#[test]
fn losing_any_one_message_costs_time_and_nothing_else() {
    let other = frame(&message(1, b"run test gic_timer 01"));
    on_every_platform(|probe| {
        let sent = frame(&message(1, ORDER));
        let copies = [
            (sent.clone(), &[(ARRIVED, ORDER)][..]),
            (damaged(&sent, &[90]), &[(ARRIVED, ORDER), (POCKED, b"")]),
            (
                damaged(&sent, &[9, 33, 70, 71, 100, 131, 170, 171, 204]),
                &[(ARRIVED, ORDER)],
            ),
            (
                damaged(&other, &[90]),
                &[(ARRIVED, b"run test gic_timer 01"), (CORRECTED, ORDER)],
            ),
        ];
        for (copy, expected) in copies {
            for lost in 0..6 {
                let mut line = Line::new(probe);
                line.send(MINI, ORDER);
                line.say_one(MINI);
                line.hear(BOARD, &copy);
                let mut events = line.events(BOARD);
                converse(&mut line, |count| count == lost);
                events.extend(line.events(BOARD));
                let seen: Vec<_> = events.iter().map(|e| (e.kind, &e.content[..])).collect();
                assert_eq!(seen, expected, "without message {lost}");
                line.events(MINI);
                assert_eq!(line.send(MINI, b"next"), 2);
                line.settle();
                assert_eq!(line.event(BOARD), event(ARRIVED, 2, b"next"));
            }
        }
    });
}

#[test]
fn another_copy_of_what_has_been_read_brings_the_answer_again() {
    on_every_platform(|probe| {
        let mut line = Line::new(probe);
        line.send(MINI, ORDER);
        let sent = line.say_one(MINI);
        line.hear(BOARD, &damaged(&sent, &[90]));
        let report = line.say_one(BOARD);
        line.hear(BOARD, &damaged(&sent, &[91]));
        assert_eq!(line.say_one(BOARD), report);
        // The message itself settles the matter.
        line.hear(BOARD, &sent);
        let receipt = line.say_one(BOARD);
        assert_eq!(body(&receipt)[0], 2);
        line.hear(BOARD, &damaged(&sent, &[92]));
        assert_eq!(line.say_one(BOARD), receipt);
        assert_eq!(line.events(BOARD), [event(ARRIVED, 1, ORDER)]);
        // What there is no place for gets no answer, so that it comes again.
        line.hear(MINI, &receipt);
        for _ in 2..=17 {
            line.send(MINI, b"more");
            line.settle();
        }
        line.send(MINI, ORDER);
        let sent = line.say_one(MINI);
        line.hear(BOARD, &damaged(&sent, &[90]));
        assert!(line.say(BOARD).is_empty());
    });
}

#[test]
fn an_end_asks_at_once_about_what_it_cannot_read_but_not_all_the_time() {
    let nothing = frame(&[2, 9, 0, 0, 0, 1, 2, 3, 4]);
    on_every_platform(|probe| {
        let mut line = Line::new(probe);
        line.wait(5 * PATIENCE);
        // Too long for a message, so perhaps two that ran into one.
        let noise = [7; 400];
        line.hear(BOARD, &noise);
        assert_eq!(body(&line.say_one(BOARD)), [4, 1, 0, 0, 0]);
        for _ in 0..9 {
            line.wait(PATIENCE / 10);
            line.hear(BOARD, &noise);
            assert!(line.say(BOARD).is_empty());
        }
        line.wait(PATIENCE / 10);
        line.hear(BOARD, &noise);
        assert_eq!(line.say(BOARD).len(), 1);
        // Once something legible has come in, the next question can get through.
        line.hear(BOARD, &nothing);
        line.hear(BOARD, &damaged(&frame(&message(1, ORDER)), &DEEP));
        assert_eq!(line.say(BOARD).len(), 1);
        // It does not ask twice about one copy, however long it searches.
        line.hear(BOARD, &nothing);
        line.work(BOARD, 10);
        assert!(line.say(BOARD).is_empty());

        // A question that was itself damaged is answered at once too.
        line.send(MINI, ORDER);
        let sent = line.say_one(MINI);
        line.hear(MINI, &damaged(&frame(&[4, 1, 0, 0, 0]), &[9]));
        assert_eq!(line.say_one(MINI), sent);
    });
}

#[test]
fn whatever_an_end_makes_of_a_message_it_ends_up_with_what_was_sent() {
    on_every_platform(|probe| {
        for answer in [2, 3] {
            let mut line = Line::new(probe);
            line.send(MINI, ORDER);
            let sent = line.say_one(MINI);
            line.hear(BOARD, &damaged(&sent, &[90]));
            line.pass(BOARD);
            assert_eq!(body(&line.say_one(MINI))[0], 5, "yes, but it gets lost");
            // The board has something else by now, whatever the reason.
            line.hear(MINI, &frame(&[answer, 1, 0, 0, 0, 9, 9, 9, 9]));
            assert_eq!(line.say_one(MINI), sent);
            line.pass(BOARD);
            line.hear(BOARD, &frame(&message(1, b"run test gic_timer 01")));
            line.settle();
            assert_eq!(line.event(BOARD), event(ARRIVED, 1, ORDER));
        }
    });
}

#[test]
fn a_report_names_only_the_bits_that_changed_in_its_own_message() {
    on_every_platform(|probe| {
        let mut line = Line::new(probe);
        line.send(MINI, ORDER);
        let sent = line.say_one(MINI);
        line.hear(BOARD, &damaged(&sent, &[90]));
        for _ in 2..=16 {
            line.settle();
            line.events(BOARD);
            line.send(MINI, b"more");
        }
        line.settle();
        line.events(BOARD);
        // This one takes the place of the first, and arrives as it was sent.
        let doubt = line.ledger(MINI).open(5, 300, CHECKABLE);
        assert_eq!(line.send_resting_on(MINI, doubt, ORDER), 17);
        line.pass(MINI);
        assert_eq!(body(&line.say_one(BOARD)).len(), 9);
    });
}

#[test]
fn a_damaged_receipt_counts_if_its_fingerprint_fits() {
    on_every_platform(|probe| {
        for fits in [true, false] {
            let mut line = Line::new(probe);
            line.send(MINI, ORDER);
            line.pass(MINI);
            let mut receipt = line.say_one(BOARD);
            if !fits {
                receipt = frame(&[2, 1, 0, 0, 0, 9, 9, 9, 9]);
            }
            line.hear(MINI, &damaged(&receipt, &[20]));
            if fits {
                line.wait(100 * PATIENCE);
                assert!(line.say(MINI).is_empty(), "it has let its copy go");
            } else {
                assert_eq!(body(&line.say_one(MINI))[0], 1, "the message again");
            }
        }
    });
}

#[test]
fn an_error_that_the_checksum_misses_is_found_by_the_fingerprint() {
    on_every_platform(|probe| {
        let mut line = Line::new(probe);
        line.send(MINI, ORDER);
        line.say_one(MINI);
        // One damaged message in four billion has a checksum that fits.
        let other = b"run test gic_timer 01";
        line.hear(BOARD, &frame(&message(1, other)));
        assert_eq!(line.event(BOARD), event(ARRIVED, 1, other));
        line.settle();
        assert_eq!(line.event(BOARD), event(CORRECTED, 1, ORDER));
        line.wait(100 * PATIENCE);
        assert_eq!((line.pass(MINI), line.pass(BOARD)), (0, 0));
    });
}

#[test]
fn a_receipt_from_before_a_restart_counts_for_nothing() {
    on_every_platform(|probe| {
        let mut line = Line { probe, now: 0 };
        line.start(MINI, 1);
        line.start(BOARD, 2);
        line.pass(MINI);
        let said = line.say(BOARD);
        assert_eq!(body(&said[0])[..5], [2, 0, 0, 0, 0]);
        line.hear(MINI, &said[0]);
        line.hear(MINI, &said[1]);
        line.send(MINI, b"first");
        line.settle();
        line.events(BOARD);
        // The next hello gets lost, while a second copy of the old receipt has
        // been on its way all this time. If it counted, the first new message
        // would be taken for the first old one, and be dropped.
        line.start(MINI, 3);
        line.say_one(MINI);
        line.hear(MINI, &said[0]);
        line.send(MINI, ORDER);
        converse(&mut line, |_| false);
        let expected = [started(1), event(ARRIVED, 1, ORDER)];
        assert_eq!(line.events(BOARD), expected);
    });
}

#[test]
fn a_damaged_answer_counts_only_if_its_fingerprint_fits() {
    let other = frame(&message(1, b"run test gic_timer 01"));
    on_every_platform(|probe| {
        // A report on the right reading, and the yes to it. Both are damaged and
        // both are read, because they name a fingerprint that fits.
        let mut line = Line::new(probe);
        line.send(MINI, ORDER);
        let sent = line.say_one(MINI);
        line.hear(BOARD, &damaged(&sent, &[90]));
        let report = line.say_one(BOARD);
        line.hear(MINI, &damaged(&report, &[60, 61]));
        assert_eq!(line.event(MINI), event(REPAIRED, 1, b""));
        let yes = line.say_one(MINI);
        assert_eq!(body(&yes)[0], 5);
        assert_eq!(line.event(BOARD).kind, ARRIVED);
        line.hear(BOARD, &damaged(&yes, &[50]));
        assert_eq!(line.event(BOARD).kind, POCKED);

        // The receipt for that is lost, and the next yes is damaged too. Its
        // sender only needs to know that the reading has been confirmed.
        line.say_one(BOARD);
        line.wait(PATIENCE);
        let yes = line.say_one(MINI);
        line.hear(BOARD, &damaged(&yes, &[50]));
        let fingerprint = crc(&sent, ETHERNET).to_le_bytes();
        let receipt = [&[2, 1, 0, 0, 0], &fingerprint[..]].concat();
        assert_eq!(body(&line.say_one(BOARD)), receipt);

        // A report on a wrong reading does not fit, and neither does a yes to
        // something else. The first brings the message again, the second the
        // report.
        let mut line = Line::new(probe);
        line.send(MINI, ORDER);
        let sent = line.say_one(MINI);
        line.hear(BOARD, &damaged(&other, &[90]));
        let report = line.say_one(BOARD);
        line.hear(MINI, &damaged(&report, &[60]));
        assert!(line.events(MINI).is_empty());
        assert_eq!(line.say_one(MINI), sent);
        let fingerprint = crc(&sent, ETHERNET).to_le_bytes();
        let yes = frame(&[&[5, 1, 0, 0, 0], &fingerprint[..]].concat());
        line.hear(BOARD, &damaged(&yes, &[50]));
        assert_eq!(line.event(BOARD).kind, ARRIVED);
        assert_eq!(line.say_one(BOARD), report);
    });
}

#[test]
fn two_ends_that_cannot_read_each_other_do_not_keep_shouting() {
    on_every_platform(|probe| {
        let mut line = Line::new(probe);
        let mut dice = Dice(6);
        line.send(MINI, ORDER);
        let mut said = 0;
        for _ in 0..200 {
            for end in [MINI, BOARD] {
                for frame in line.say(end) {
                    said += 1;
                    let flips = dice.flips(&frame, 25);
                    line.hear(1 - end, &damaged(&frame, &flips));
                }
            }
        }
        // The order, two questions, and the order once more.
        assert!(said <= 4, "{said} messages without any time going by");
        converse(&mut line, |_| false);
        assert_eq!(line.event(BOARD), event(ARRIVED, 1, ORDER));
    });
}

#[test]
fn an_order_that_a_restart_interrupted_is_handed_back() {
    on_every_platform(|probe| {
        let mut line = Line::new(probe);
        line.send(MINI, b"first");
        line.settle();
        line.send(MINI, ORDER);
        line.send(MINI, b"third");
        let sent = line.say_one(MINI);
        line.events(BOARD);
        line.start(BOARD, 3);
        // The board has no idea what this is about.
        line.hear(BOARD, &sent);
        assert!(line.events(BOARD).is_empty());
        converse(&mut line, |_| false);
        let events = line.events(MINI);
        let kinds: Vec<_> = events
            .iter()
            .map(|event| (event.kind, event.number))
            .collect();
        assert_eq!(kinds, [(FORGOTTEN, 2), (FORGOTTEN, 3), (STARTED, 4)]);
        assert_eq!(line.events(BOARD), [started(0)]);
        // Whether to give the order again is not for the link to decide.
        assert_eq!(line.send(MINI, ORDER), 1);
        line.settle();
        assert_eq!(line.event(BOARD), event(ARRIVED, 1, ORDER));
    });
}

#[test]
fn no_number_is_given_out_again_before_the_program_knows_what_became_of_the_last() {
    on_every_platform(|probe| {
        let mut line = Line::new(probe);
        line.send(MINI, ORDER);
        line.say_one(MINI);
        line.start(BOARD, 3);
        converse(&mut line, |_| false);
        // What the program says now is still meant for the end that is gone. It
        // goes nowhere, and the program learns that together with the rest.
        assert_eq!(line.send(MINI, b"meant for the last one"), 2);
        assert_eq!(line.send_once(MINI, b"this too"), 3);
        assert!(!line.amend(MINI, 2, 0, b"nor can it be amended"));
        converse(&mut line, |_| false);
        assert_eq!(line.events(BOARD), [started(0)]);
        let nowhere = Event {
            count: 2,
            ..event(STARTED, 2, b"")
        };
        assert_eq!(line.events(MINI), [event(FORGOTTEN, 1, b""), nowhere]);
        assert_eq!(line.send(MINI, b"next"), 1);
        line.settle();
        assert_eq!(line.event(BOARD), event(ARRIVED, 1, b"next"));
    });
}

#[test]
fn a_sender_that_restarts_can_give_the_same_order_again() {
    on_every_platform(|probe| {
        let mut line = Line::new(probe);
        line.send(MINI, ORDER);
        let sent = line.say_one(MINI);
        line.hear(BOARD, &damaged(&sent, &[90]));
        let arrived = line.event(BOARD);
        line.start(MINI, 3);
        assert_eq!(line.ledger(BOARD).judge(arrived.set, 0), WAIT);
        line.send(MINI, ORDER);
        converse(&mut line, |_| false);
        assert_eq!(line.events(BOARD), [started(1), event(ARRIVED, 1, ORDER)]);
        // Whoever could have confirmed the first one is gone.
        assert_eq!(line.ledger(BOARD).judge(arrived.set, 0), IMPASSE);

        // A message that the program has not looked at yet is not swept away.
        line.send(MINI, b"not looked at");
        line.settle();
        line.start(MINI, 4);
        line.settle();
        let expected = [event(ARRIVED, 2, b"not looked at"), started(1)];
        assert_eq!(line.events(BOARD), expected);
        converse(&mut line, |_| false);
        assert_eq!(line.send(MINI, b"now"), 1);
        line.settle();
        assert_eq!(line.event(BOARD), event(ARRIVED, 1, b"now"));
    });
}

#[test]
fn news_about_a_message_settles_its_own_repair_and_no_other() {
    on_every_platform(|probe| {
        for (secondhand, news) in [
            (false, "yes"),
            (true, "yes"),
            (false, "another copy"),
            (false, "a restart"),
        ] {
            let mut line = Line::new(probe);
            let mut doubt = 0;
            if secondhand {
                doubt = line.ledger(MINI).open(5, 300, CHECKABLE);
            }
            line.send_resting_on(MINI, doubt, ORDER);
            let sent = line.say_one(MINI);
            let bits: &[usize] = if secondhand { &[] } else { &[90] };
            line.hear(BOARD, &damaged(&sent, bits));
            let set = line.event(BOARD).set;
            // The program finds out by itself that this was right, and the
            // ledger gives the place to another repair.
            let mut ledger = line.ledger(BOARD);
            ledger.call(24, [set]);
            assert!((0..64).any(|_| ledger.open(6, 300, CHECKABLE) == set));
            line.ledger(MINI).call(24, [doubt]);
            let mut expected = Vec::new();
            match news {
                "another copy" => line.hear(BOARD, &sent),
                "a restart" => {
                    line.start(MINI, 3);
                    expected.push(started(1));
                }
                _ => {}
            }
            line.settle();
            line.wait(PATIENCE);
            line.settle();
            assert_eq!(line.events(BOARD), expected, "{news}");
            assert_eq!(line.ledger(BOARD).judge(set, 0), WAIT, "{news}");
        }
    });
}

#[test]
fn a_reading_that_was_checked_before_the_program_looked_is_no_pox_to_it() {
    let other = frame(&message(1, b"run test gic_timer 01"));
    on_every_platform(|probe| {
        for wrong in [false, true] {
            let mut line = Line::new(probe);
            line.send(MINI, ORDER);
            let sent = line.say_one(MINI);
            line.hear(BOARD, &damaged(if wrong { &other } else { &sent }, &[90]));
            line.settle();
            assert_eq!(line.event(BOARD), event(ARRIVED, 1, ORDER));
            assert_eq!(
                line.ledger(BOARD).risk(u64::MAX),
                0,
                "nothing is left of it"
            );
        }
    });
}

#[test]
fn the_next_message_does_not_wait_until_the_last_reading_is_confirmed() {
    on_every_platform(|probe| {
        let mut line = Line::new(probe);
        line.send(MINI, ORDER);
        line.send(MINI, b"next");
        let sent = line.say_one(MINI);
        line.hear(BOARD, &damaged(&sent, &[90]));
        line.pass(BOARD);
        let said: Vec<_> = line.say(MINI).iter().map(|frame| body(frame)).collect();
        assert_eq!(said.len(), 2, "{said:x?}");
        assert_eq!((said[0][0], &said[1]), (5, &message(2, b"next")));
    });
}

#[test]
fn a_full_outbox_refuses_and_nothing_in_it_is_lost_or_reordered() {
    on_every_platform(|probe| {
        let mut line = Line::new(probe);
        let numbers: Vec<_> = (1..=10u8).map(|i| line.send(MINI, &[i])).collect();
        assert_eq!(numbers, [1, 2, 3, 4, 5, 6, 7, 8, 0, 0]);
        line.settle();
        let arrived: Vec<_> = line
            .events(BOARD)
            .into_iter()
            .map(|event| event.content)
            .collect();
        assert_eq!(arrived, (1..=8u8).map(|i| vec![i]).collect::<Vec<_>>());
        assert_eq!(line.send(MINI, &[9]), 9);
        assert_eq!(line.send(MINI, &[]), 0);
        assert_eq!(line.send(MINI, &[1; 241]), 0);
        assert_eq!(line.send(MINI, &[1; 240]), 10);
        line.settle();
        assert_eq!(
            line.events(BOARD).pop(),
            Some(event(ARRIVED, 10, &[1; 240]))
        );
    });
}

#[test]
fn a_program_that_is_slow_to_look_misses_nothing() {
    on_every_platform(|probe| {
        let mut line = Line::new(probe);
        let mut given = 0u8;
        let mut arrived = Vec::new();
        while arrived.len() < 100 {
            for _ in 0..40 {
                if given < 100 && line.send(MINI, &[given + 1]) != 0 {
                    given += 1;
                }
                line.pass(MINI);
                line.pass(BOARD);
            }
            line.wait(20 * PATIENCE);
            arrived.extend(line.events(BOARD).into_iter().map(|event| event.content[0]));
        }
        assert_eq!(arrived, (1..=100).collect::<Vec<u8>>());
    });
}

#[test]
fn a_message_keeps_its_place_until_the_program_has_looked_at_it() {
    on_every_platform(|probe| {
        let mut line = Line::new(probe);
        line.send(MINI, b"one");
        line.settle();
        line.send_once(MINI, b"vanishes");
        line.say_one(MINI);
        for _ in 3..=16 {
            line.send(MINI, b"more");
            line.settle();
        }
        // The search for the seventeenth is still going on when it is given up,
        // and its place is the one that the first is in.
        line.send_once(MINI, ORDER);
        let sent = line.say_one(MINI);
        line.hear(BOARD, &damaged(&sent, &DEEP));
        line.send(MINI, b"last");
        line.settle();
        while line.work(BOARD, 1000) {}
        let events = line.events(BOARD);
        assert_eq!(events[0], event(ARRIVED, 1, b"one"));
        let numbers: Vec<_> = events
            .iter()
            .map(|event| (event.kind, event.number))
            .collect();
        let mut expected = vec![(ARRIVED, 1), (LOST, 2)];
        expected.extend((3..=16).map(|number| (ARRIVED, number)));
        expected.extend([(LOST, 17), (ARRIVED, 18)]);
        assert_eq!(numbers, expected);
    });
}

/// Let `count` pieces of news pile up at one end.
fn pile_up(line: &mut Line, end: u8, count: usize) {
    for _ in 0..count {
        line.send(end, ORDER);
        let sent = line.say_one(end);
        line.hear(1 - end, &damaged(&sent, &[90]));
        line.settle();
        line.events(1 - end);
    }
}

#[test]
fn news_waits_at_the_other_end_while_a_program_has_no_room_for_it() {
    let other = frame(&message(1, b"run test gic_timer 01"));
    on_every_platform(|probe| {
        // The board has read an order, rightly or not. Its program is far behind
        // when the yes comes in, or a second copy, or what the order really was.
        for (reading, second_copy) in [(true, false), (true, true), (false, false)] {
            let mut line = Line::new(probe);
            line.send(MINI, ORDER);
            let sent = line.say_one(MINI);
            line.hear(BOARD, &damaged(if reading { &sent } else { &other }, &[90]));
            let order = line.event(BOARD);
            let report = line.say_one(BOARD);
            pile_up(&mut line, BOARD, 40);
            let mut answer = sent.clone();
            if !second_copy {
                line.hear(MINI, &report);
                answer = line.say_one(MINI);
            }
            line.hear(BOARD, &answer);
            assert!(line.say(BOARD).is_empty());
            let events = line.events(BOARD);
            assert!(events.len() == 32 && events.iter().all(|event| event.kind == REPAIRED));
            converse(&mut line, |_| false);
            let news = line.event(BOARD);
            if reading {
                assert_eq!((news.kind, news.set), (POCKED, order.set));
            } else {
                assert_eq!((news.kind, news.wrong), (CORRECTED, order.set));
                assert_eq!(news.content, ORDER);
            }
        }
    });
}

#[test]
fn there_is_always_room_for_the_news_of_a_restart() {
    on_every_platform(|probe| {
        let mut line = Line::new(probe);
        pile_up(&mut line, MINI, 40);
        for number in 41..=48 {
            assert_eq!(line.send(MINI, ORDER), number);
        }
        // However often it restarts before the program looks, that is news once.
        for session in 3..60 {
            line.start(BOARD, session);
            line.pass(BOARD);
        }
        let kinds: Vec<_> = line.events(MINI).iter().map(|event| event.kind).collect();
        let expected = [&[REPAIRED; 32][..], &[FORGOTTEN; 8], &[STARTED]].concat();
        assert_eq!(kinds, expected);
        converse(&mut line, |_| false);
        assert!(line.events(MINI).is_empty());
        assert_eq!(line.send(MINI, ORDER), 1);
        line.settle();
        assert_eq!(line.events(BOARD), [started(0), event(ARRIVED, 1, ORDER)]);
    });
}

#[test]
fn a_program_that_looks_late_can_still_tell_one_restart_from_the_next() {
    on_every_platform(|probe| {
        let mut line = Line::new(probe);
        for (session, content) in [(3, b"second"), (4, b"third!")] {
            assert_ne!(line.send(MINI, b"meant for the last one"), 0);
            line.start(BOARD, session);
            line.settle();
            line.send(BOARD, content);
            line.settle();
        }
        let restart = |number, count| Event {
            count,
            ..event(STARTED, number, b"")
        };
        // Neither the message that was on its way nor the one after it got there.
        let mut expected = vec![event(FORGOTTEN, 1, b""), restart(2, 1)];
        expected.extend([event(ARRIVED, 1, b"second"), restart(3, 0)]);
        assert_eq!(line.events(MINI), expected);
        converse(&mut line, |_| false);
        assert_eq!(line.event(MINI), event(ARRIVED, 1, b"third!"));
        assert_eq!(line.events(BOARD), [started(0)]);
    });
}

#[test]
fn a_program_that_waits_for_room_goes_on_when_the_other_end_restarts() {
    on_every_platform(|probe| {
        let mut line = Line::new(probe);
        // The board has more to say than the Mini takes in, and its program looks
        // at no new order before it has said all that.
        for number in 1..=8 {
            assert_eq!(line.send(BOARD, b"done"), number);
        }
        assert_eq!(line.send(BOARD, b"done"), 0);
        line.send(MINI, ORDER);
        line.pass(MINI);
        line.start(MINI, 3);
        line.pass(MINI);
        assert_eq!(line.send(BOARD, b"done"), 9);
        let mut expected = vec![event(ARRIVED, 1, ORDER)];
        expected.extend((1..=8).map(|number| event(FORGOTTEN, number, b"")));
        expected.push(Event {
            count: 1,
            ..event(STARTED, 9, b"")
        });
        assert_eq!(line.events(BOARD), expected);
        converse(&mut line, |_| false);
        assert_eq!(line.send(MINI, ORDER), 1);
        assert_eq!(line.send(BOARD, b"ready"), 1);
        line.settle();
        assert_eq!(line.event(BOARD), event(ARRIVED, 1, ORDER));
        assert_eq!(line.events(MINI), [started(0), event(ARRIVED, 1, b"ready")]);
    });
}

#[test]
fn an_answer_to_one_program_never_reaches_the_one_after_it() {
    on_every_platform(|probe| {
        let mut line = Line { probe, now: 0 };
        line.start(MINI, 1);
        line.start(BOARD, 2);
        line.pass(MINI);
        line.pass(BOARD);
        // The receipt for the board's hello gets lost, and its answer to the
        // order has to wait for that.
        line.send(MINI, ORDER);
        let said = line.say(MINI);
        assert_eq!(said.len(), 2);
        line.hear(BOARD, &said[1]);
        assert_eq!(line.events(BOARD), [started(0), event(ARRIVED, 1, ORDER)]);
        assert_eq!(line.send(BOARD, b"done"), 1);
        line.start(MINI, 3);
        converse(&mut line, |_| false);
        assert_eq!(line.events(MINI), [started(0)]);
        assert_eq!(line.events(BOARD), [event(FORGOTTEN, 1, b""), started(2)]);
    });
}

#[test]
fn nothing_is_taken_for_a_message_from_before_a_restart() {
    on_every_platform(|probe| {
        let mut line = Line::new(probe);
        line.send(BOARD, b"ready");
        line.settle();
        // The program has yet to look at that, and the Mini is still working on
        // a damaged copy of the next message, when the board restarts.
        let next = frame(&message(2, ORDER));
        line.hear(MINI, &damaged(&next, &DEEP));
        line.say(MINI);
        line.start(BOARD, 3);
        line.pass(BOARD);
        assert!(!line.work(MINI, 1_000_000));
        line.hear(MINI, &next);
        line.hear(MINI, &damaged(&next, &[90]));
        assert_eq!(line.events(MINI), [event(ARRIVED, 1, b"ready"), started(1)]);
    });
}

#[test]
fn a_program_that_is_behind_is_told_later_that_there_is_no_answer() {
    on_every_platform(|probe| {
        let mut line = Line::new(probe);
        for _ in 0..40 {
            line.send(MINI, ORDER);
            let sent = line.say_one(MINI);
            line.hear(BOARD, &damaged(&sent, &[90]));
            line.settle();
            line.events(BOARD);
        }
        line.send(MINI, ORDER);
        for _ in 0..200 {
            line.say(MINI);
            line.wait(PATIENCE);
        }
        let events = line.events(MINI);
        assert!(events.len() == 32 && events.iter().all(|event| event.kind == REPAIRED));
        for _ in 0..40 {
            line.say(MINI);
            line.wait(PATIENCE);
        }
        assert_eq!(line.event(MINI), event(SILENT, 41, b""));
    });
}

#[test]
fn an_end_that_gets_no_answer_says_so_once_and_goes_on_trying() {
    on_every_platform(|probe| {
        for noise in [&[][..], &[7; 40]] {
            let mut line = Line::new(probe);
            line.send(MINI, ORDER);
            let mut tries = 0;
            for _ in 0..400 {
                let said = line.say(MINI);
                tries += said.iter().filter(|frame| body(frame)[0] == 1).count();
                // A line that picks up noise is no better than one that is dead.
                line.hear(MINI, noise);
                line.wait(PATIENCE);
            }
            assert_eq!(line.events(MINI), [event(SILENT, 1, b"")]);
            if noise.is_empty() {
                // Ever further apart, up to 16 times the first wait.
                assert!((25..35).contains(&tries), "{tries}");
            }
            converse(&mut line, |_| false);
            assert_eq!(line.event(BOARD), event(ARRIVED, 1, ORDER));
            // After that it is told again when there is no answer.
            line.send(MINI, ORDER);
            for _ in 0..100 {
                line.say(MINI);
                line.wait(PATIENCE);
            }
            assert_eq!(line.events(MINI), [event(SILENT, 2, b"")]);
        }
    });
}

#[test]
fn an_end_that_owes_an_answer_itself_does_not_call_the_other_one_silent() {
    on_every_platform(|probe| {
        let mut line = Line::new(probe);
        let doubt = line.ledger(BOARD).open(5, 300, CHECKABLE);
        line.send_resting_on(BOARD, doubt, b"too hot");
        line.settle();
        for _ in 0..100 {
            line.wait(PATIENCE);
            assert!(line.say(BOARD).is_empty());
        }
        assert!(line.events(BOARD).is_empty());
        // Once it has said yes, it is the other one's turn.
        line.ledger(BOARD).call(24, [doubt]);
        for _ in 0..100 {
            line.wait(PATIENCE);
            line.say(BOARD);
        }
        assert_eq!(line.event(BOARD), event(SILENT, 1, b""));
    });
}

#[test]
fn a_repair_is_trusted_less_on_a_line_that_has_been_clean() {
    on_every_platform(|probe| {
        let mut line = Line::new(probe);
        for _ in 0..600 {
            line.send(MINI, &[0x33; 240]);
            line.settle();
            line.events(BOARD);
        }
        // On a line where bits hardly ever change, one changed bit is still the
        // likely story. Three are not, and neither would be a lucky find.
        line.send(MINI, ORDER);
        let sent = line.say_one(MINI);
        line.hear(BOARD, &damaged(&sent, &[90]));
        let arrived = line.event(BOARD);
        assert!((40..100).contains(&arrived.risk), "{arrived:?}");
        line.settle();
        line.events(BOARD);
        line.send(MINI, ORDER);
        let sent = line.say_one(MINI);
        line.hear(BOARD, &damaged(&sent, &DEEP));
        assert!(!line.work(BOARD, u32::MAX));
        assert!(line.events(BOARD).is_empty());
        line.settle();
        assert_eq!(line.event(BOARD).kind, ARRIVED);
    });
}

#[test]
fn a_repair_that_cannot_be_recorded_is_not_used() {
    on_every_platform(|probe| {
        let mut line = Line::new(probe);
        let mut sets = 0;
        for _ in 0..64 {
            line.send_once(MINI, ORDER);
            let sent = line.say_one(MINI);
            line.hear(BOARD, &damaged(&sent, &[90]));
            sets |= line.event(BOARD).set;
        }
        assert_eq!(sets, u64::MAX);
        line.settle();
        line.send(MINI, ORDER);
        let sent = line.say_one(MINI);
        line.hear(BOARD, &damaged(&sent, &[90]));
        assert!(line.events(BOARD).is_empty());
        assert_eq!((line.pass(BOARD), line.pass(MINI)), (1, 1));
        assert_eq!(line.event(BOARD), event(ARRIVED, 65, ORDER));
    });
}

#[test]
fn a_message_is_used_only_if_the_ledger_has_room_for_all_that_it_rests_on() {
    on_every_platform(|probe| {
        let mut line = Line::new(probe);
        for source in 0..63 {
            line.ledger(BOARD).open(source, 10, CHECKABLE);
        }
        let doubt = line.ledger(MINI).open(5, 300, CHECKABLE);
        line.send_resting_on(MINI, doubt, ORDER);
        let sent = line.say_one(MINI);
        // The damage takes up one place, and what it rests on another.
        line.hear(BOARD, &damaged(&sent, &[90]));
        assert_eq!(body(&line.say_one(BOARD))[0], 4, "what was that?");
        assert_ne!(line.ledger(BOARD).open(63, 10, CHECKABLE), 0);
        line.hear(BOARD, &sent);
        assert!(line.events(BOARD).is_empty() && line.say(BOARD).is_empty());

        // The sender has to keep track of what its messages rest on, too.
        let mut line = Line::new(probe);
        assert_eq!(line.send(BOARD, b"sure"), 1);
        let doubt = line.ledger(BOARD).open(5, 300, CHECKABLE);
        for result in 1..=128 {
            assert!(line.ledger(BOARD).note(result, doubt));
        }
        assert_eq!(line.send_resting_on(BOARD, doubt, b"not sure"), 0);
        assert!(!line.amend(BOARD, 1, doubt, b"not sure"));
        assert!(line.ledger(BOARD).note(1, 0));
        assert_eq!(line.send_resting_on(BOARD, doubt, b"not sure"), 2);
    });
}

#[test]
fn a_damaged_copy_is_only_read_as_a_message_that_can_be_on_its_way() {
    on_every_platform(|probe| {
        for (number, read) in [(31, false), (32, true), (47, true), (48, false)] {
            let mut line = Line::new(probe);
            let mut news = message(39, b"74.2 C");
            news[0] |= 0x40;
            line.hear(BOARD, &frame(&news));
            line.events(BOARD);
            // The next one is number 40.
            line.hear(BOARD, &damaged(&frame(&message(number, ORDER)), &[90]));
            let events = line.events(BOARD);
            let arrived = events
                .iter()
                .any(|event| (event.kind, event.number) == (ARRIVED, number));
            assert_eq!(arrived, read, "{number}: {events:?}");
            let answer = if read { 3 } else { 4 };
            assert_eq!(body(&line.say_one(BOARD))[0], answer);
        }
    });
}

#[test]
fn the_risk_follows_what_the_line_has_done() {
    on_every_platform(|probe| {
        let mut line = Line::new(probe);
        // Nobody knows what this first one was, and after a restart nobody will.
        let mut heard = vec![damaged(&frame(&message(1, ORDER)), &DEEP)];
        let hello = |session| [&[1, 0, 0, 0, 0, session][..], &[0; 12]].concat();
        let order = |number| frame(&message(number, ORDER));
        heard.extend([frame(&hello(9)), order(1)]);
        // An answer with one changed bit, and many that arrive as they were sent.
        let answer = frame(&[2, 9, 0, 0, 0, 1, 2, 3, 4]);
        heard.push(damaged(&answer, &[20]));
        heard.extend(vec![answer; 2000]);
        // What happened to that answer has nothing to do with the next message.
        heard.push(order(2));
        // One changed bit that is read, and three of which it is clear only
        // later what they were.
        heard.push(damaged(&order(3), &[90]));
        heard.extend([damaged(&order(4), &DEEP), order(4)]);
        // Of two such copies in a row, the first is never explained.
        heard.extend([&DEEP, &DEEP].map(|flips| damaged(&order(5), flips)));
        heard.push(order(5));
        // One that is cut short, one that is all garbage.
        heard.extend([vec![7; 3], order(6)]);
        let garbage = order(7).iter().map(|byte| (byte ^ 0x17).max(1)).collect();
        heard.extend([garbage, order(7)]);
        // One that lost a byte, and one that is read wrong.
        heard.extend([[&order(8)[..8], &order(8)[9..]].concat(), order(8)]);
        let wrong_one = damaged(&frame(&message(9, b"run test gic_timer 01")), &[90]);
        let far = wrong_one
            .iter()
            .zip(order(9))
            .map(|(a, b)| (a ^ b).count_ones());
        // What is never explained had four changed bits at least, or was damaged
        // in another way, and counts as both.
        let never = 2;
        let flips = 4 + 1 + 1 + 3 + 3 + far.sum::<u32>() + 4 * never;
        let others = 4 + 3 + never;
        heard.extend([wrong_one, order(9)]);
        heard.push(damaged(&order(10), &[90, 91]));
        for frame in &heard {
            line.hear(BOARD, frame);
        }
        let last = line.events(BOARD).pop().unwrap();
        assert_eq!((last.kind, last.number), (ARRIVED, 10));

        // Before all this, the two ends had said hello.
        let bytes: usize = heard.iter().map(Vec::len).sum::<usize>() + 24 + 23;
        let frames = 4000 + heard.len() as u32 + 2;
        let bits = 4000 + 8 * bytes as u32;
        let expected = 1e9 * wrong(248, 0, 2, 0, true, bits / flips, frames / others);
        let risk = f64::from(last.risk);
        assert!(
            (risk - expected).abs() < expected / 50.0,
            "{risk} for {expected}"
        );
    });
}

#[test]
fn a_line_is_not_taken_for_a_better_one_because_most_copies_are_unreadable() {
    // One bit in 250 changes, and only copies with one or two such bits are read
    // here. Most have more, and nobody can say how many.
    on_every_platform(|probe| {
        let mut line = Line::new(probe);
        let mut storm = Storm {
            dice: Dice(17),
            flip_in: 250,
            drop_in: usize::MAX,
            swap_in: 1,
        };
        for _ in 0..1000 {
            line.send(MINI, &[0x33; 100]);
            for end in [MINI, BOARD] {
                storm.carry(&mut line, end);
                line.events(1 - end);
            }
            line.wait(PATIENCE);
        }
        converse(&mut line, |_| false);
        line.events(BOARD);
        assert!(line.send(MINI, &[0x33; 100]) > 200);
        let sent = line.say_one(MINI);
        line.hear(BOARD, &damaged(&sent, &[90, 500]));
        let risk = f64::from(line.event(BOARD).risk);
        let bits = 8 * (sent.len() as u32 - 5) + 32;
        let real = 1e9 * wrong(bits, 0, 2, 0, true, 250, 1_000_000);
        eprintln!("{risk} claimed for {real:.0}");
        assert!(
            (0.8 * real..2.0 * real).contains(&risk),
            "{risk} for {real}"
        );
    });
}

#[test]
fn a_link_does_not_start_in_memory_that_is_too_small() {
    on_every_platform(|probe| {
        let start = |words: u32| [1, 0, PATIENCE, words].map(u32::to_le_bytes).concat();
        assert_eq!(
            probe.ask(40, &[&[0][..], &start(4096)].concat()),
            [1, 0, 0, 0]
        );
        assert_eq!(probe.ask(40, &[&[0][..], &start(2000)].concat()), [0; 4]);
    });
}

#[test]
fn after_a_restart_the_next_order_just_works() {
    on_every_platform(|probe| {
        let mut line = Line::new(probe);
        line.send(MINI, b"first");
        line.settle();
        line.events(BOARD);
        for session in 3..6 {
            line.start(BOARD, session << 32);
            converse(&mut line, |_| false);
            assert_eq!(line.events(MINI), [started(2)]);
            assert_eq!(line.events(BOARD), [started(0)]);
            assert_eq!(line.send(MINI, ORDER), 1);
            assert_eq!(line.send(BOARD, b"ready"), 1);
            converse(&mut line, |_| false);
            assert_eq!(line.events(BOARD), [event(ARRIVED, 1, ORDER)]);
            assert_eq!(line.events(MINI), [event(ARRIVED, 1, b"ready")]);
        }
    });
}

#[test]
fn a_restart_is_noticed_once_even_when_its_first_message_is_lost() {
    on_every_platform(|probe| {
        let mut line = Line::new(probe);
        line.start(BOARD, 3);
        line.say_one(BOARD);
        line.send(MINI, b"too early");
        line.settle();
        // The board does not know who says that, and says hello once more.
        assert_eq!(line.events(MINI), [event(FORGOTTEN, 1, b""), started(2)]);
        assert_eq!(line.send(MINI, ORDER), 1);
        line.settle();
        assert_eq!(line.events(BOARD), [started(0), event(ARRIVED, 1, ORDER)]);
        // That was one restart, and nothing more comes of it.
        converse(&mut line, |_| false);
        assert!(line.events(MINI).is_empty());
        assert_eq!(line.send(MINI, b"next"), 2);
        line.settle();
        assert_eq!(line.event(BOARD), event(ARRIVED, 2, b"next"));
    });
}

#[test]
fn readings_are_wrong_as_often_as_their_risk_says() {
    // Long messages on a bad line: about four changed bits in each. Half of the
    // readings that are found at three changes are wrong.
    let mut dice = Dice(7);
    let content: Vec<_> = (0..240).map(|_| dice.roll(255) as u8 + 1).collect();
    let sent = frame(&message(7, &content));
    let mut got = Vec::new();
    while got.len() < 160 {
        let bits: Vec<_> = (0..8 * sent.len())
            .filter(|_| dice.roll(500) == 0)
            .collect();
        let copy = damaged(&sent, &bits);
        if !bits.is_empty() && !copy.contains(&0) {
            got.push(copy);
        }
    }
    let search = Search {
        flip_in: 500,
        other_in: 1_000_000,
        ..SEARCH
    };
    on_every_platform(|probe| {
        let (mut wrong, mut expected, mut spread) = (0.0, 0.0, 0.0);
        for read in probe.repair_each(&got, search) {
            if read.outcome == FOUND {
                let risk = f64::from(read.risk) / 1e9;
                expected += risk;
                spread += risk * (1.0 - risk);
                wrong += f64::from(u8::from(read.wire != sent));
            }
        }
        eprintln!("{wrong} readings were wrong, and {expected:.1} were expected to be");
        assert!(expected > 5.0);
        assert!((wrong - expected).abs() < 3.5 * spread.sqrt());
    });
}

/// A line that changes one bit in `flip_in` and loses one byte in `drop_in`, the
/// zero bytes that separate messages included. One order in `swap_in` is changed
/// so much that a different order becomes the nearest reading.
struct Storm {
    dice: Dice,
    flip_in: usize,
    drop_in: usize,
    swap_in: usize,
}

impl Storm {
    fn carry(&mut self, line: &mut Line, from: u8) {
        let mut bytes = Vec::new();
        for wire in line.say(from) {
            let mut order = body(&wire);
            let mut wire = [&[0], &wire[..], &[0]].concat();
            if order[0] == 1 && order.ends_with(b"!") && self.dice.roll(self.swap_in) == 0 {
                let last = order.len() - 2;
                order[last] ^= 1;
                wire = [&[0], &frame(&order)[..], &[0]].concat();
                // One more changed bit, or nobody could tell.
                flip(&mut wire, 8 * last + 17);
            } else {
                for bit in 0..8 * wire.len() {
                    if self.dice.roll(self.flip_in) == 0 {
                        flip(&mut wire, bit);
                    }
                }
            }
            bytes.extend(wire);
        }
        bytes.retain(|_| self.dice.roll(self.drop_in) != 0);
        line.call(42, 1 - from, &bytes);
    }
}

/// The end that gives orders and the end that carries them out, each with a
/// program that acts on whatever it has, sure of it or not.
#[derive(Default)]
struct Work {
    given: u32,
    /// What each order said, and the number of the message with its result.
    orders: Vec<(String, u64, u32)>,
    results: Vec<String>,
    poxed: u32,
    corrected: u32,
}

impl Work {
    const ORDERS: u32 = 300;

    fn order(number: u32) -> String {
        format!("order {number}: {:x}!", number.wrapping_mul(0x9e37_79b1))
    }

    fn result(order: &str) -> String {
        format!("did {order}")
    }

    fn give(&mut self, line: &mut Line) {
        if self.given < Self::ORDERS && line.send(MINI, Self::order(self.given + 1).as_bytes()) != 0
        {
            self.given += 1;
        }
    }

    /// The board carries out what it has read, and starts over when it learns
    /// that it read it wrong.
    fn carry_out(&mut self, line: &mut Line) -> bool {
        let events = line.events(BOARD);
        for event in &events {
            let content = String::from_utf8_lossy(&event.content).into_owned();
            match event.kind {
                ARRIVED => {
                    self.orders.push((content, event.set, 0));
                    assert_eq!(event.number as usize, self.orders.len());
                    self.poxed += u32::from(event.set != 0);
                }
                CORRECTED => {
                    self.corrected += 1;
                    let (order, set, message) = &mut self.orders[event.number as usize - 1];
                    (*order, *set) = (content, event.set);
                    if *message != 0 {
                        assert_eq!(line.messages_to_amend(BOARD), [*message]);
                        let result = Self::result(order);
                        assert!(line.amend(BOARD, *message, *set, result.as_bytes()));
                    }
                    assert_eq!(line.ledger(BOARD).call(30, [event.wrong]), [event.wrong]);
                }
                POCKED => self.orders[event.number as usize - 1].1 = 0,
                REPAIRED | MISREAD | SILENT => {}
                _ => panic!("{event:?}"),
            }
        }
        for (order, set, message) in self.orders.iter_mut().filter(|order| order.2 == 0) {
            *message = line.send_resting_on(BOARD, *set, Self::result(order).as_bytes());
            if *message == 0 {
                break;
            }
        }
        !events.is_empty()
    }

    fn collect(&mut self, line: &mut Line) -> bool {
        let events = line.events(MINI);
        for event in &events {
            let content = String::from_utf8_lossy(&event.content).into_owned();
            match event.kind {
                ARRIVED => {
                    self.results.push(content);
                    assert_eq!(event.number as usize, self.results.len());
                }
                CORRECTED => {
                    self.results[event.number as usize - 1] = content;
                    assert_eq!(line.ledger(MINI).call(30, [event.wrong]), [event.wrong]);
                }
                POCKED | REPAIRED | MISREAD | SILENT => {}
                _ => panic!("{event:?}"),
            }
        }
        !events.is_empty()
    }
}

#[test]
fn every_order_is_carried_out_once_and_rightly_whatever_the_line_does() {
    let lines = [
        (8, 1000, 3000, 30),
        (9, 200, 1000, 30),
        (10, 100_000, 100, 10_000),
        (11, 300, 500, 4),
    ];
    for (seed, flip_in, drop_in, swap_in) in lines {
        on_every_platform(|probe| {
            let mut line = Line::new(probe);
            let mut storm = Storm {
                dice: Dice(seed),
                flip_in,
                drop_in,
                swap_in,
            };
            let mut work = Work::default();
            let mut quiet = 0;
            while quiet < 200 {
                quiet += 1;
                work.give(&mut line);
                storm.carry(&mut line, MINI);
                line.work(BOARD, 20_000);
                let busy = work.carry_out(&mut line);
                storm.carry(&mut line, BOARD);
                line.work(MINI, 20_000);
                if work.collect(&mut line) || busy {
                    quiet = 0;
                }
                line.wait(PATIENCE / 10);
            }
            let Work {
                poxed, corrected, ..
            } = work;
            eprintln!("1 bit in {flip_in}: {poxed} orders read from damaged copies, {corrected} of them wrongly");
            let orders: Vec<_> = (1..=Work::ORDERS).map(Work::order).collect();
            let done: Vec<_> = work.orders.iter().map(|order| order.0.clone()).collect();
            assert_eq!(done, orders);
            assert_eq!(
                work.results,
                orders
                    .iter()
                    .map(|order| Work::result(order))
                    .collect::<Vec<_>>()
            );
            // By now every guess has been checked, at both ends.
            for end in [MINI, BOARD] {
                assert_eq!(line.ledger(end).risk(u64::MAX), 0);
            }
        });
    }
}

#[test]
fn whatever_was_unreadable_is_sorted_out_without_waiting() {
    on_every_platform(|probe| {
        let ruin = |frame: &[u8]| damaged(frame, &[9, 33, 44, 50, 61, 70, 71]);
        // A receipt that cannot be read at all. The message goes out again.
        let mut line = Line::new(probe);
        line.send(MINI, ORDER);
        line.pass(MINI);
        let receipt = line.say_one(BOARD);
        line.hear(MINI, &ruin(&receipt));
        line.settle();
        assert_eq!(line.events(BOARD), [event(ARRIVED, 1, ORDER)]);

        // A yes that cannot be read. The board is waiting for number 3 by then,
        // which was never sent. It is told again what it asked about before.
        line.send(MINI, ORDER);
        let sent = line.say_one(MINI);
        line.hear(BOARD, &damaged(&sent, &[90]));
        line.pass(BOARD);
        let yes = line.say_one(MINI);
        line.hear(BOARD, &ruin(&yes));
        line.settle();
        let kinds: Vec<_> = line.events(BOARD).iter().map(|event| event.kind).collect();
        assert_eq!(kinds, [ARRIVED]);
        line.events(MINI);
        assert_eq!(line.send(MINI, b"next"), 3);
        line.settle();
        assert_eq!(line.event(BOARD), event(ARRIVED, 3, b"next"));
    });
}

#[test]
fn the_wait_for_an_answer_begins_when_the_last_byte_is_out() {
    on_every_platform(|probe| {
        let mut line = Line::new(probe);
        // Message 9 takes the place that message 1 had.
        for number in 1..=9 {
            line.send(MINI, ORDER);
            let mut said = line.call(43, MINI, &5u32.to_le_bytes());
            // A line so slow that the message is still going out by now.
            line.wait(1000 * PATIENCE);
            said.extend(line.call(43, MINI, &4000u32.to_le_bytes()));
            let sent = frame(&message(number, ORDER));
            assert_eq!(said, [&[0], &sent[..], &[0]].concat());
            line.wait(PATIENCE - 1);
            assert!(line.say(MINI).is_empty());
            line.wait(1);
            // The second copy is slow too, but that is no reason for a third.
            let mut again = line.call(43, MINI, &5u32.to_le_bytes());
            line.wait(PATIENCE);
            again.extend(line.call(43, MINI, &4000u32.to_le_bytes()));
            assert_eq!(again, said);
            line.hear(BOARD, &sent);
            line.settle();
            assert!(line.events(MINI).is_empty());
        }
    });
}

#[test]
fn an_answer_about_a_message_that_is_not_out_changes_nothing() {
    on_every_platform(|probe| {
        let mut line = Line::new(probe);
        line.send(MINI, ORDER);
        line.settle();
        // First while nothing is out, and then while message 9 is, which has the
        // place that message 1 had.
        for next in [1, 9] {
            while line.send(MINI, ORDER) < next {
                line.settle();
            }
            line.say(MINI);
            for kind in [2, 3] {
                let answer = frame(&[kind, 1, 0, 0, 0, 9, 9, 9, 9]);
                line.hear(MINI, &answer);
                line.hear(MINI, &damaged(&answer, &[20]));
                assert!(line.say(MINI).is_empty(), "{kind} during {next}");
            }
            line.wait(PATIENCE);
            line.settle();
            assert!(line.events(MINI).is_empty());
        }
    });
}

#[test]
fn an_end_that_hears_something_does_not_wait_longer_and_longer() {
    on_every_platform(|probe| {
        // What it can only read by repairing it is something, too.
        for damage in [&[][..], &[90]] {
            let mut line = Line::new(probe);
            line.send(MINI, ORDER);
            let mut tries = 0;
            for number in 1..=30 {
                let said = line.say(MINI);
                tries += said.iter().filter(|frame| body(frame)[0] == 1).count();
                // This is no answer, but proof that there is someone out there.
                let mut news = message(number, b"74.2 C");
                news[0] |= 0x40;
                line.hear(MINI, &damaged(&frame(&news), damage));
                assert_eq!(line.event(MINI).kind, ARRIVED);
                line.wait(PATIENCE);
            }
            assert_eq!(tries, 30);
        }
    });
}

#[test]
fn what_rests_on_pox_is_pox_at_the_other_end_too() {
    on_every_platform(|probe| {
        // Whichever message gets lost, it ends the same way.
        for lost in 0..9 {
            let mut line = Line::new(probe);
            line.send(MINI, ORDER);
            let sent = line.say_one(MINI);
            line.hear(BOARD, &damaged(&sent, &[90]));
            let order = line.event(BOARD);
            // The board has a result before it knows if it read the order right.
            assert_eq!(line.send_resting_on(BOARD, order.set, b"pass"), 1);
            if lost == 8 {
                line.pass(BOARD);
                let events = line.events(MINI);
                let result = events.last().unwrap();
                assert_eq!((result.kind, &result.content[..]), (ARRIVED, &b"pass"[..]));
                assert_eq!((result.set.count_ones(), result.risk), (1, order.risk));
                assert_eq!(line.ledger(MINI).judge(result.set, 0), WAIT);
            }
            converse(&mut line, |count| count == lost);
            let mut results = Vec::new();
            for event in line.events(MINI) {
                assert!(
                    [ARRIVED, POCKED, REPAIRED].contains(&event.kind),
                    "{event:?}"
                );
                assert_eq!(event.risk, 0, "everything is settled by now: {event:?}");
                results.extend((event.kind == ARRIVED).then_some(event.content));
            }
            if lost != 8 {
                assert_eq!(results, [b"pass"]);
            }
            // Neither end is still holding on to anything.
            for number in 2..10 {
                assert_eq!(line.send(BOARD, b"next"), number);
            }
        }
    });
}

#[test]
fn a_result_of_a_wrong_reading_is_amended_at_the_other_end() {
    on_every_platform(|probe| {
        let mut line = Line::new(probe);
        line.send(MINI, ORDER);
        line.say_one(MINI);
        let nearest = frame(&message(1, b"run test gic_timer 01"));
        line.hear(BOARD, &damaged(&nearest, &[90]));
        let order = line.event(BOARD);
        line.send_resting_on(BOARD, order.set, b"01 fails");
        line.pass(BOARD);
        let result = line.events(MINI).pop().unwrap();
        assert_eq!(result.content, b"01 fails");
        assert!(line.messages_to_amend(BOARD).is_empty());

        line.pass(MINI);
        let corrected = line.event(BOARD);
        assert_eq!((corrected.kind, corrected.wrong), (CORRECTED, order.set));
        assert_eq!(line.messages_to_amend(BOARD), [1]);
        assert!(line.amend(BOARD, 1, corrected.set, b"07 passes"));
        assert!(line.messages_to_amend(BOARD).is_empty());
        converse(&mut line, |_| false);
        let expected = Event {
            wrong: result.set,
            ..event(CORRECTED, 1, b"07 passes")
        };
        assert_eq!(line.event(MINI), expected);
        assert_eq!(line.ledger(MINI).judge(result.set, 999_999_999), REDO);
        assert!(
            !line.amend(BOARD, 1, 0, b"too late"),
            "it has been received"
        );
    });
}

#[test]
fn a_message_that_may_have_been_received_for_good_cannot_be_amended() {
    on_every_platform(|probe| {
        let mut line = Line::new(probe);
        line.send(MINI, b"draft");
        assert!(line.amend(MINI, 1, 0, ORDER), "it has not gone out yet");
        line.pass(MINI);
        // The receipt is on its way. The other end would take an amendment for
        // one more copy of what it has, and nobody would ever read it.
        assert!(!line.amend(MINI, 1, 0, b"too late"));
        line.settle();
        assert_eq!(line.event(BOARD), event(ARRIVED, 1, ORDER));

        // The same goes for a result once the yes to it is out.
        line.send(MINI, ORDER);
        let sent = line.say_one(MINI);
        line.hear(BOARD, &damaged(&sent, &[90]));
        let order = line.event(BOARD);
        line.send_resting_on(BOARD, order.set, b"pass");
        line.pass(BOARD);
        line.pass(MINI);
        line.wait(0);
        let said = line.say(BOARD);
        assert_eq!(body(said.last().unwrap())[0], 5);
        assert!(!line.amend(BOARD, 1, 0, b"fail"));
    });
}

#[test]
fn only_a_message_that_is_still_here_can_be_amended_and_only_to_a_message() {
    on_every_platform(|probe| {
        let mut line = Line { probe, now: 0 };
        line.start(MINI, 1);
        assert!(!line.amend(MINI, 0, 0, ORDER), "the hello is not a message");
        line.send(MINI, ORDER);
        for (number, content) in [(2, ORDER), (9, ORDER), (1, b""), (1, &[1; 241])] {
            assert!(!line.amend(MINI, number, 0, content), "{number}");
        }
        assert!(line.amend(MINI, 1, 0, &[1; 240]));
    });
}

#[test]
fn an_amended_message_can_rest_on_something_new() {
    let other = frame(&message(1, b"run test gic_timer 01"));
    on_every_platform(|probe| {
        let mut line = Line::new(probe);
        line.send(MINI, ORDER);
        line.say_one(MINI);
        line.hear(BOARD, &damaged(&other, &[90]));
        let first = line.event(BOARD);
        let report = line.say_one(BOARD);
        // The result arrives damaged, so at the other end it rests on two things.
        line.send_resting_on(BOARD, first.set, b"01 fails");
        let sent = line.say_one(BOARD);
        line.hear(MINI, &damaged(&sent, &[90]));
        let result = line.event(MINI);
        assert_eq!(result.set.count_ones(), 2);
        line.say_one(MINI);

        // The order was read wrong. By the time that the result is worked out
        // again, it depends on another order that may have been read wrong.
        line.hear(MINI, &report);
        line.pass(MINI);
        line.pass(BOARD);
        line.send(MINI, b"and test 02");
        let sent = line.say_one(MINI);
        line.hear(BOARD, &damaged(&sent, &[90]));
        let second = line.events(BOARD).pop().unwrap();
        line.say_one(BOARD);
        assert!(line.amend(BOARD, 1, second.set, b"07 passes"));
        let amended = line.say_one(BOARD);
        line.hear(MINI, &amended);
        let news = line.events(MINI).pop().unwrap();
        assert_eq!(
            (news.kind, &news.content[..]),
            (CORRECTED, &b"07 passes"[..])
        );
        assert_eq!((news.wrong, news.set.count_ones()), (result.set, 1));
        assert_eq!(news.risk, second.risk);
        // This one was not damaged, so the report names no changed bits.
        let fingerprint = crc(&amended, ETHERNET).to_le_bytes();
        let report = [&[3, 1, 0, 0, 0], &fingerprint[..]].concat();
        assert_eq!(body(&line.say_one(MINI)), report);
        converse(&mut line, |_| false);
        let pocked = Event {
            set: news.set,
            ..event(POCKED, 1, b"")
        };
        assert!(line.events(MINI).contains(&pocked));
    });
}

#[test]
fn a_correction_keeps_its_place_until_the_program_has_looked_at_it() {
    let other = frame(&message(1, b"run test gic_timer 01"));
    on_every_platform(|probe| {
        let mut line = Line::new(probe);
        line.send(MINI, ORDER);
        line.say_one(MINI);
        line.hear(BOARD, &damaged(&other, &[90]));
        let order = line.event(BOARD);
        line.settle();
        // The seventeenth would go where the first is.
        for _ in 2..=17 {
            line.send(MINI, b"more");
            line.settle();
        }
        let corrected = Event {
            wrong: order.set,
            ..event(CORRECTED, 1, ORDER)
        };
        assert_eq!(line.events(BOARD)[0], corrected);
    });
}

#[test]
fn a_second_copy_settles_the_damage_but_not_what_the_message_rests_on() {
    on_every_platform(|probe| {
        for looks_at_once in [true, false] {
            let mut line = Line::new(probe);
            let doubt = line.ledger(MINI).open(5, 300, CHECKABLE);
            line.send_resting_on(MINI, doubt, ORDER);
            let sent = line.say_one(MINI);
            line.hear(BOARD, &damaged(&sent, &[90]));
            let mut events = Vec::new();
            if looks_at_once {
                events = line.events(BOARD);
            }
            line.say_one(BOARD);
            line.hear(BOARD, &sent);
            let report = line.say_one(BOARD);
            let fingerprint = crc(&sent, ETHERNET).to_le_bytes();
            let expected = [&[3, 1, 0, 0, 0], &fingerprint[..]].concat();
            assert_eq!(body(&report), expected);
            line.hear(MINI, &report);
            assert!(line.say(MINI).is_empty(), "it is not sure of it itself");
            line.ledger(MINI).call(24, [doubt]);
            line.wait(0);
            line.settle();
            events.extend(line.events(BOARD));
            if looks_at_once {
                let sets: Vec<_> = events.iter().map(|event| event.set).collect();
                let kinds: Vec<_> = events.iter().map(|event| event.kind).collect();
                assert_eq!(kinds, [ARRIVED, POCKED, POCKED]);
                assert_eq!((sets[1] ^ sets[2], sets[1].count_ones()), (sets[0], 1));
            } else {
                assert_eq!(events, [event(ARRIVED, 1, ORDER)]);
            }
        }
    });
}

#[test]
fn damage_on_the_way_adds_to_the_risk_that_a_message_brings() {
    on_every_platform(|probe| {
        let mut line = Line::new(probe);
        line.send(MINI, ORDER);
        let sent = line.say_one(MINI);
        line.hear(BOARD, &damaged(&sent, &[90, 91]));
        let order = line.event(BOARD);
        assert!((200..600).contains(&order.risk), "{order:?}");
        line.send_resting_on(BOARD, order.set, b"pass");
        let said = line.say(BOARD);
        assert_eq!(said.len(), 2, "a report on the order, and the result");
        line.hear(MINI, &said[0]);
        line.hear(MINI, &damaged(&said[1], &[90]));
        let result = line.events(MINI).pop().unwrap();
        assert_eq!((result.set.count_ones(), result.risk), (2, order.risk + 1));
        // One yes answers for both.
        converse(&mut line, |_| false);
        let pocked = Event {
            set: result.set,
            ..event(POCKED, 1, b"")
        };
        assert_eq!(line.event(MINI), pocked);
    });
}

#[test]
fn a_risk_that_nobody_can_check_is_passed_on_as_such() {
    on_every_platform(|probe| {
        for looks_at_once in [true, false] {
            let mut line = Line::new(probe);
            line.send_once(MINI, b"74.6 C");
            let sent = line.say_one(MINI);
            line.hear(BOARD, &damaged(&sent, &[30, 77]));
            let reading = line.event(BOARD);
            line.send_resting_on(BOARD, reading.set, b"too hot");
            line.pass(BOARD);
            let mut events = Vec::new();
            if looks_at_once {
                events = line.events(MINI);
                assert_eq!(line.ledger(MINI).judge(events[0].set, 0), WAIT);
            }
            // The board can say no more, says that, and lets go. Whoever was
            // waiting for a check learns that none will come, and learns it once
            // even when the receipt for that is lost.
            line.pass(MINI);
            line.pass(BOARD);
            line.say_one(MINI);
            converse(&mut line, |_| false);
            events.extend(line.events(MINI));
            let verdict = &events[0];
            let expected = (ARRIVED, &b"too hot"[..], reading.risk);
            assert_eq!((verdict.kind, &verdict.content[..], verdict.risk), expected);
            let abandoned = Event {
                set: verdict.set,
                risk: verdict.risk,
                ..event(ABANDONED, 1, b"")
            };
            let news = if looks_at_once {
                vec![abandoned]
            } else {
                vec![]
            };
            assert_eq!(events[1..], news);
            assert_eq!(line.ledger(MINI).judge(verdict.set, 0), IMPASSE);
            assert_eq!(line.ledger(BOARD).call(30, [reading.set]), [reading.set]);
            // The next message in the same place has nothing to do with it.
            for number in 2..=17 {
                assert_eq!(line.send(BOARD, b"next"), number);
                line.settle();
                assert_eq!(line.event(MINI), event(ARRIVED, number, b"next"));
            }
        }
    });
}

#[test]
fn a_hello_that_comes_twice_begins_one_conversation() {
    on_every_platform(|probe| {
        let mut line = Line { probe, now: 0 };
        line.start(MINI, 1);
        // The second time, the Mini begins again because the board has.
        for session in [2, 3] {
            line.start(BOARD, session);
            line.pass(BOARD);
            let hello = line.say(MINI).pop().unwrap();
            line.hear(BOARD, &hello);
            line.say(BOARD);
            // The answer to it gets lost, so it comes again.
            line.hear(BOARD, &hello);
            assert_eq!(body(&line.say_one(BOARD))[..5], [2, 0, 0, 0, 0]);
            assert_eq!(line.event(BOARD), started(0));
            line.hear(BOARD, &hello);
            line.pass(BOARD);
            line.events(MINI);
        }
    });
}

#[test]
fn nothing_from_before_a_restart_comes_up_after_it() {
    on_every_platform(|probe| {
        let mut line = Line::new(probe);
        // The board has a receipt to send, a question to ask and a damaged copy
        // to work on when the Mini starts again.
        line.send(MINI, b"first");
        line.pass(MINI);
        assert_eq!(line.event(BOARD).kind, ARRIVED);
        line.hear(BOARD, &damaged(&frame(&message(2, ORDER)), &DEEP));
        line.start(MINI, 3);
        line.pass(MINI);
        assert!(!line.work(BOARD, 1_000_000));
        let said = line.say(BOARD);
        let said: Vec<_> = said.iter().map(|frame| body(frame)[..5].to_vec()).collect();
        assert_eq!(
            said,
            [[2, 0, 0, 0, 0], [1, 0, 0, 0, 0]],
            "receipt and hello"
        );
        assert_eq!(line.event(BOARD), started(1));
    });
}

#[test]
fn a_message_never_reaches_the_program_after_the_one_that_it_was_meant_for() {
    on_every_platform(|probe| {
        let mut line = Line::new(probe);
        // The board starts again, and what the Mini says to that gets lost. The
        // board starts once more, and this time its own hello does.
        line.start(BOARD, 3);
        line.pass(BOARD);
        line.say(MINI);
        assert_eq!(line.event(MINI), started(1));
        assert_eq!(line.send(MINI, b"for the second"), 1);
        line.start(BOARD, 4);
        line.say_one(BOARD);
        line.wait(PATIENCE);
        line.pass(MINI);
        let said = line.say(BOARD);
        assert_eq!(said.len(), 2, "a receipt, and its hello again");
        // The Mini still takes this for the second board, but the receipt says
        // that the third one has received its hello.
        line.hear(MINI, &said[0]);
        assert!(line.say(MINI).is_empty());
        line.hear(MINI, &said[1]);
        assert_eq!(line.events(MINI), [event(FORGOTTEN, 1, b""), started(2)]);
        assert_eq!(line.send(MINI, b"for the third"), 1);
        converse(&mut line, |_| false);
        // That board has seen two hellos from the Mini, and each began a new
        // conversation.
        let expected = [started(0), started(0), event(ARRIVED, 1, b"for the third")];
        assert_eq!(line.events(BOARD), expected);
    });
}

#[test]
fn a_hello_is_received_even_if_it_says_something_new_the_second_time() {
    on_every_platform(|probe| {
        let mut line = Line { probe, now: 0 };
        line.start(MINI, 1);
        line.start(BOARD, 2);
        line.pass(MINI);
        // The receipt gets lost, but not the board's hello. So the next time the
        // Mini says hello, it knows the board.
        let said = line.say(BOARD);
        line.hear(MINI, &said[1]);
        line.wait(PATIENCE);
        line.settle();
        line.send(MINI, ORDER);
        line.settle();
        assert_eq!(line.events(BOARD), [started(0), event(ARRIVED, 1, ORDER)]);
    });
}

#[test]
fn a_restart_is_noticed_even_when_the_session_has_the_same_number_again() {
    on_every_platform(|probe| {
        // The Mini can tell because the board knew it before, and does not now.
        // That it knew it shows in its receipt for the hello, or in a message.
        for (receipt, message) in [(true, true), (false, true), (true, false)] {
            let mut line = Line { probe, now: 0 };
            line.start(MINI, 1);
            line.start(BOARD, 2);
            line.pass(BOARD);
            line.pass(MINI);
            line.send(BOARD, b"ready");
            let said = line.say(BOARD);
            assert_eq!(body(&said[0])[..5], [2, 0, 0, 0, 0]);
            let mut expected = vec![started(0)];
            if receipt {
                line.hear(MINI, &said[0]);
            }
            if message {
                line.hear(MINI, &said[1]);
                expected.push(event(ARRIVED, 1, b"ready"));
            }
            assert_eq!(line.events(MINI), expected);
            line.start(BOARD, 2);
            line.send(BOARD, b"ready");
            converse(&mut line, |_| false);
            assert_eq!(line.events(MINI), [started(1), event(ARRIVED, 1, b"ready")]);
            assert_eq!(line.send(MINI, ORDER), 1);
            line.settle();
            assert_eq!(line.events(BOARD), [started(0), event(ARRIVED, 1, ORDER)]);
        }
    });
}

#[test]
fn a_session_can_have_the_number_of_one_that_is_long_gone() {
    on_every_platform(|probe| {
        let mut line = Line::new(probe);
        line.send(BOARD, b"ready");
        line.settle();
        // While the program has yet to look at that, the board starts again, and
        // once more. What the Mini says to the board in between gets lost.
        line.start(BOARD, 3);
        line.pass(BOARD);
        line.say(MINI);
        line.start(BOARD, 2);
        line.events(MINI);
        converse(&mut line, |_| false);
        assert_eq!(line.send(MINI, ORDER), 1);
        line.settle();
        assert_eq!(line.events(BOARD), [started(0), event(ARRIVED, 1, ORDER)]);
    });
}

#[test]
fn an_end_can_begin_a_new_conversation_without_having_restarted() {
    on_every_platform(|probe| {
        let mut line = Line::new(probe);
        line.start(BOARD, 3);
        converse(&mut line, |_| false);
        line.events(MINI);
        for number in 1..=8 {
            line.settle();
            assert_eq!(line.send(MINI, ORDER), number);
        }
        let sent = line.say_one(MINI);
        line.hear(MINI, &damaged(&frame(&message(1, b"ready")), &[60]));
        let doubt = line.event(MINI).set;
        assert_eq!(line.ledger(MINI).judge(doubt, 0), WAIT);
        // The board's session is still number 3, and it still knows the Mini. So
        // only what it says itself counts from one again.
        let hello = [&[1, 0, 0, 0, 0, 3][..], &[0; 7], &[1, 0, 0, 0, 1]].concat();
        line.hear(MINI, &frame(&hello));
        assert_eq!(line.event(MINI), started(0));
        assert_eq!(line.ledger(MINI).judge(doubt, 0), IMPASSE);
        assert_eq!(body(&line.say_one(MINI))[..5], [2, 0, 0, 0, 0]);
        line.hear(MINI, &frame(&message(1, b"ready again")));
        assert_eq!(line.event(MINI), event(ARRIVED, 1, b"ready again"));
        line.say_one(MINI);
        line.wait(PATIENCE);
        assert_eq!(line.say_one(MINI), sent);
    });
}

#[test]
fn nothing_goes_to_an_end_before_it_has_said_who_it_is() {
    on_every_platform(|probe| {
        let mut line = Line { probe, now: 0 };
        line.start(MINI, 1);
        line.start(BOARD, 2);
        line.send(MINI, b"first");
        line.pass(MINI);
        // The board has received the Mini's hello, but its own gets lost.
        let said = line.say(BOARD);
        assert_eq!(body(&said[0])[..5], [2, 0, 0, 0, 0]);
        line.hear(MINI, &said[0]);
        assert!(line.say(MINI).is_empty());
        // So when another board takes its place, nothing has been lost with it.
        line.start(BOARD, 3);
        converse(&mut line, |_| false);
        assert_eq!(line.events(MINI), [started(0)]);
        let expected = [started(0), event(ARRIVED, 1, b"first")];
        assert_eq!(line.events(BOARD), expected);
    });
}

/// A message, and what its sender may believe about it.
struct Note {
    from: u8,
    content: String,
    /// Its sender kept a copy, still runs, and has not been told of any doubt.
    trusted: bool,
    /// The other end has started again since, so it may have been there before.
    swallowed: bool,
    /// Its sender has been told that it came too late to be sent.
    unsent: bool,
    /// After how many starts of its sender it was sent, and of the other program,
    /// if that had said something to which this could be an answer.
    by: usize,
    answers: Option<usize>,
}

/// What a program has been told that a message says.
struct Told {
    at: u8,
    /// After how many starts of that program.
    by: usize,
    content: String,
    /// What that still rests on.
    set: u64,
}

/// Two programs that send each other messages and can start again at any time.
struct Exchange<'a> {
    line: Line<'a>,
    count: usize,
    notes: Vec<Note>,
    told: Vec<Told>,
    /// For each program, which of the notes its messages are, by number, and
    /// which of the readings belong to the messages that it got.
    sent: [HashMap<u32, usize>; 2],
    got: [HashMap<u32, usize>; 2],
    /// How often each program has started, and after which of these starts it said
    /// what the other one last heard from it.
    starts: [usize; 2],
    heard: [Option<usize>; 2],
}

impl Exchange<'_> {
    /// Something that nobody has said before, and that no storm turns into
    /// something that somebody has.
    fn news(&mut self, end: u8) -> String {
        self.count += 2;
        format!("{end} says {}!", self.count)
    }

    fn start(&mut self, end: u8, session: u64) {
        for note in &mut self.notes {
            note.trusted &= note.from != end;
            note.swallowed |= note.from != end;
        }
        let index = usize::from(end);
        self.sent[index].clear();
        self.got[index].clear();
        self.starts[index] += 1;
        self.heard[1 - index] = None;
        self.line.start(end, session);
    }

    /// Send something. Every other message rests on what came in last.
    fn send(&mut self, end: u8, keep: bool) -> bool {
        let content = self.news(end);
        let last = self.got[usize::from(end)].values().max();
        let set = last.map_or(0, |last| self.told[*last].set) * (self.count as u64 / 2 % 2);
        let number = if keep {
            self.line.send_resting_on(end, set, content.as_bytes())
        } else {
            self.line.send_once(end, content.as_bytes())
        };
        if number != 0 {
            self.sent[usize::from(end)].insert(number, self.notes.len());
            self.notes.push(Note {
                from: end,
                content,
                trusted: keep,
                swallowed: false,
                unsent: false,
                by: self.starts[usize::from(end)],
                answers: self.heard[usize::from(1 - end)],
            });
        }
        number != 0
    }

    fn look(&mut self, end: u8) {
        let mut wrong = 0;
        for event in self.line.events(end) {
            let content = String::from_utf8_lossy(&event.content).into_owned();
            let got = &mut self.got[usize::from(end)];
            match event.kind {
                ARRIVED => {
                    let said = |note: &&Note| note.from != end && note.content == content;
                    if let Some(note) = self.notes.iter().find(said) {
                        self.heard[usize::from(1 - end)] = Some(note.by);
                    }
                    let set = event.set;
                    let before = got.insert(event.number, self.told.len());
                    assert!(before.is_none(), "{event:?}");
                    self.told.push(Told {
                        at: end,
                        by: self.starts[usize::from(end)],
                        content,
                        set,
                    });
                }
                CORRECTED => {
                    let told = &mut self.told[got[&event.number]];
                    (told.content, told.set) = (content, event.set);
                    wrong |= event.wrong;
                }
                POCKED => self.told[got[&event.number]].set &= !event.set,
                STARTED => {
                    got.clear();
                    self.heard[usize::from(1 - end)] = None;
                    for number in event.number..event.number + event.count {
                        let note = self.sent[usize::from(end)][&number];
                        self.notes[note].unsent = true;
                    }
                }
                FORGOTTEN => {
                    let note = self.sent[usize::from(end)][&event.number];
                    self.notes[note].trusted = false;
                }
                _ => assert!([LOST, SILENT, REPAIRED, MISREAD, ABANDONED].contains(&event.kind)),
            }
        }
        for number in self.line.messages_to_amend(end) {
            let content = self.news(end);
            assert!(self.line.amend(end, number, 0, content.as_bytes()));
            self.notes[self.sent[usize::from(end)][&number]].content = content;
        }
        assert_eq!(self.line.ledger(end).call(30, [wrong]), [wrong]);
    }

    /// Let both ends finish what they are doing on a line that does nothing.
    fn calm_down(&mut self) {
        for _ in 0..60 {
            for end in [MINI, BOARD] {
                self.line.pass(end);
                self.look(end);
            }
            self.line.wait(PATIENCE);
        }
        assert_eq!((self.line.pass(MINI), self.line.pass(BOARD)), (0, 0));
    }
}

#[test]
fn nothing_goes_missing_or_wrong_in_silence_however_often_the_ends_restart() {
    on_every_platform(|probe| {
        for seed in 0..60 {
            let mut dice = Dice(1000 + seed);
            // In every other run, a session often has the number of the last one.
            let few = seed % 2 == 1;
            let mut storm = Storm {
                dice: Dice(seed),
                flip_in: 300,
                drop_in: 1000,
                swap_in: 10,
            };
            let mut exchange = Exchange {
                line: Line { probe, now: 0 },
                count: 0,
                notes: Vec::new(),
                told: Vec::new(),
                sent: Default::default(),
                got: Default::default(),
                starts: [0; 2],
                heard: [None; 2],
            };
            exchange.start(MINI, 1);
            exchange.start(BOARD, 2);
            for round in 0..80 {
                let end = dice.roll(2) as u8;
                if dice.roll(10) == 0 {
                    let session = if few {
                        dice.roll(2) as u64
                    } else {
                        100 + round
                    };
                    exchange.start(end, session);
                }
                exchange.send(end, dice.roll(6) != 0);
                for end in [MINI, BOARD] {
                    storm.carry(&mut exchange.line, end);
                    exchange.line.work(end, 5000);
                    if dice.roll(3) == 0 {
                        exchange.look(end);
                    }
                }
                exchange.line.wait(dice.roll(3) as u32 * PATIENCE / 2);
            }
            exchange.calm_down();
            assert!(exchange.send(MINI, true) && exchange.send(BOARD, true));
            exchange.calm_down();

            let Exchange { notes, told, .. } = exchange;
            for told in told.iter().filter(|told| told.set == 0) {
                let said = |note: &&Note| note.from != told.at && note.content == told.content;
                let said: Vec<_> = notes.iter().filter(said).collect();
                assert_eq!(said.len(), 1, "seed {seed}: {}", told.content);
                // An answer to one program never reaches the one after it, if the
                // two can be told apart.
                let right = few || said[0].answers.is_none_or(|start| start == told.by);
                assert!(right, "seed {seed}: not for this one, {}", told.content);
            }
            for note in notes {
                let heard = |told: &&Told| note.from != told.at && note.content == told.content;
                let count = told.iter().filter(heard).count();
                assert!(count <= 1, "seed {seed}: twice, {}", note.content);
                let safe = note.trusted && !note.swallowed && !note.unsent;
                assert!(count == 1 || !safe, "seed {seed}: never, {}", note.content);
                assert!(
                    count == 0 || !note.unsent,
                    "seed {seed}: sent, {}",
                    note.content
                );
            }
        }
    });
}

#[test]
fn whatever_comes_in_a_link_stays_within_its_memory() {
    for platform in &PLATFORMS {
        let flood = platform.build("flood", &[platform.numbers, "flood.oc"], "exe");
        if let Some(mut flood) = platform.start(&flood) {
            let status = flood.status().unwrap();
            assert!(status.success(), "{}: {status}", platform.target);
        }
    }
}

/// Carry bytes from one program to another. One bit in 1,000 changes on the way,
/// and one byte in 2,000 is lost.
fn relay(mut from: impl Read, mut to: impl Write, mut dice: Dice) {
    let mut bytes = [0; 4096];
    while let Ok(count @ 1..) = from.read(&mut bytes) {
        let mut carried = Vec::new();
        for byte in &bytes[..count] {
            let flips = (0..8).filter(|_| dice.roll(1000) == 0);
            let byte = flips.fold(*byte, |byte, bit| byte ^ 1 << bit);
            if dice.roll(2000) != 0 {
                carried.push(byte);
            }
        }
        if to.write_all(&carried).is_err() {
            return;
        }
    }
}

/// Connect a program that gives 200 orders to one that carries them out. The
/// first ends once it has the right answer to every order and is sure of it. In
/// the middle of its work it is stopped and started again, while the other one
/// goes on as if nothing had happened.
fn work_over_a_bad_line(giver: &mut Command, worker: &mut Command, seed: u64) {
    for command in [&mut *giver, &mut *worker] {
        command.stdin(Stdio::piped()).stdout(Stdio::piped());
    }
    giver.stderr(Stdio::piped());
    let mut worker = worker.spawn().unwrap();
    let there = File::from(OwnedFd::from(worker.stdin.take().unwrap()));
    let back = File::from(OwnedFd::from(worker.stdout.take().unwrap()));
    let deadline = Instant::now() + Duration::from_secs(120);
    let (status, report) = std::thread::scope(|scope| {
        let mut connect = |limit, seed| {
            let mut giver = giver.spawn().unwrap();
            let (from, to) = (giver.stdout.take().unwrap(), giver.stdin.take().unwrap());
            let (there, back) = (&there, &back);
            scope.spawn(move || relay(back, to, Dice(seed + 1)));
            let relay = scope.spawn(move || relay(from.take(limit), there, Dice(seed)));
            (giver, relay)
        };
        let (mut first, relay) = connect(3000, seed);
        while !relay.is_finished() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(1));
        }
        let _ = (first.kill(), first.wait());
        let (mut second, _) = connect(u64::MAX, seed + 2);
        let mut status = None;
        while status.is_none() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
            status = second.try_wait().unwrap();
        }
        let _ = (second.kill(), worker.kill(), worker.wait());
        let mut report = String::new();
        let mut errors = second.stderr.take().unwrap();
        errors.read_to_string(&mut report).unwrap();
        (status, report)
    });
    assert!(
        status.is_some_and(|status| status.success()),
        "{status:?} {report}"
    );
    eprint!("{report}");
    assert!(
        !report.starts_with("0 "),
        "the line did nothing to the orders"
    );
}

const GIVER: [&str; 3] = ["text.oc", "giver.oc", "line_linux.oc"];
const WORKER: [&str; 3] = ["text.oc", "worker.oc", "line_linux.oc"];

fn giver() -> Command {
    let host = PLATFORMS
        .iter()
        .find(|host| host.architecture == std::env::consts::ARCH)
        .unwrap();
    Command::new(host.build("giver", &[&[host.numbers], &GIVER[..]].concat(), "exe"))
}

#[test]
fn two_programs_do_their_work_over_a_bad_line() {
    for (seed, platform) in (20..).zip(&PLATFORMS) {
        let worker = platform.build(
            "worker",
            &[&[platform.numbers], &WORKER[..]].concat(),
            "exe",
        );
        if let Some(mut worker) = platform.start(&worker) {
            work_over_a_bad_line(&mut giver(), &mut worker, seed);
        }
    }
}

/// The same work on a board with nothing under it: QEMU's AArch64 "virt", with
/// its serial port for a line. OCORE_TEST_QEMU_SYSTEM_AARCH64 names the emulator.
/// Clang and LLD put the image together.
#[test]
fn a_board_without_an_operating_system_does_the_same_work() {
    let worker = PLATFORMS[1].build("board.o", &["text.oc", "worker.oc", "line_virt.oc"], "obj");
    let Some(emulator) = std::env::var_os("OCORE_TEST_QEMU_SYSTEM_AARCH64") else {
        eprintln!("built but NOT executed; OCORE_TEST_QEMU_SYSTEM_AARCH64 is not set");
        return;
    };
    let start =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ocore_pox_link/start_virt.S");
    let (start_object, image) = (
        worker.with_extension("start.o"),
        worker.with_extension("elf"),
    );
    let run = |command: &mut Command| assert!(command.status().unwrap().success(), "{command:?}");
    run(Command::new("clang")
        .args(["--target=aarch64-unknown-none", "-c"])
        .args([&start, Path::new("-o"), &start_object]));
    run(Command::new("ld.lld")
        .args([
            "-e",
            "_start",
            "-Ttext=0x40080000",
            "--section-start=.text.start=0x40200000",
        ])
        .args([&start_object, &worker, Path::new("-o"), &image]));
    let mut board = Command::new(emulator);
    board.args([
        "-M",
        "virt",
        "-cpu",
        "cortex-a72",
        "-m",
        "64",
        "-nodefaults",
        "-display",
        "none",
    ]);
    board.args([
        "-chardev",
        "stdio,id=line,signal=off",
        "-serial",
        "chardev:line",
    ]);
    board.arg("-kernel").arg(image);
    work_over_a_bad_line(&mut giver(), &mut board, 30);
}
