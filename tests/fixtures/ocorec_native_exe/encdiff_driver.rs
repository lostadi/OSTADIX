// Standalone driver for how `ocorec --emit exe` reads and encodes instructions,
// compiled with nothing else from the compiler. The argument names the target.
// Reads one instruction per stdin line and prints, per line:
//   OK <hex bytes> [FIX <kind>@<offset>...]   or   ERR <message>
// Used only as the device-under-test side of a differential test against
// llvm-mc; it never assembles anything itself.
#![allow(dead_code)]

#[path = "@OCORE@/common.rs"]
mod common;
use common::Target;

#[path = "@OCORE@/assembly.rs"]
mod assembly;
#[path = "@OCORE@/assembly_aarch64.rs"]
mod assembly_aarch64;
#[path = "@OCORE@/assembly_riscv64.rs"]
mod assembly_riscv64;
#[path = "@OCORE@/assembly_x86_64.rs"]
mod assembly_x86_64;
#[path = "@OCORE@/native_exe_aarch64.rs"]
mod native_exe_aarch64;
#[path = "@OCORE@/native_exe_common.rs"]
mod native_exe_common;
#[path = "@OCORE@/native_exe_elf.rs"]
mod native_exe_elf;
#[path = "@OCORE@/native_exe_rv64.rs"]
mod native_exe_rv64;
#[path = "@OCORE@/native_exe_x86_64.rs"]
mod native_exe_x86_64;

use std::io::{self, BufRead, Write};

use native_exe_common::{Fixup, Machine};

fn encode<I: Machine>(line: &str) -> Result<(Vec<u8>, Vec<Fixup>), String> {
    let instruction = I::parse(line)?;
    // What a typed instruction prints as is what the rest of the compiler
    // gives to an external assembler.
    let printed = instruction.to_string();
    assert_eq!(I::parse(&printed).as_ref(), Ok(&instruction), "{line}");
    let (mut bytes, mut fixups) = (Vec::new(), Vec::new());
    let far = I::TARGET == Target::X86_64UnknownNone;
    I::encode(&instruction, far, &mut bytes, &mut fixups)?;
    Ok((bytes, fixups))
}

fn main() {
    let target = std::env::args().nth(1).expect("a target argument");
    let encode = match target.as_str() {
        "x86_64" => encode::<assembly_x86_64::X86_64>,
        "aarch64" => encode::<assembly_aarch64::Aarch64>,
        "rv64gc" => encode::<assembly_riscv64::Riscv64>,
        other => panic!("unknown target {other}"),
    };
    let mut out = io::stdout().lock();
    for line in io::stdin().lock().lines() {
        match encode(&line.expect("read line")) {
            Ok((bytes, fixups)) => {
                let hex: Vec<String> = bytes.iter().map(|b| format!("{b:02x}")).collect();
                write!(out, "OK {}", hex.join(" ")).unwrap();
                for fixup in &fixups {
                    write!(out, " FIX {:?}@{}", fixup.kind, fixup.at).unwrap();
                }
                writeln!(out).unwrap();
            }
            Err(error) => writeln!(out, "ERR {}", error.replace('\n', " ")).unwrap(),
        }
    }
}
