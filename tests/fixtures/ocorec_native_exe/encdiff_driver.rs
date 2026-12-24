// Standalone driver for the instruction encoders of `ocorec --emit exe`,
// compiled with nothing else from the compiler. The argument names the target.
// Reads one instruction per stdin line and prints, per line:
//   OK <hex bytes> [FIX <kind>@<offset>...]   or   ERR <message>
// Used only as the device-under-test side of a differential test against
// llvm-mc; it never assembles anything itself.

#[allow(dead_code)]
#[path = "@OCORE@/native_exe_common.rs"]
mod native_exe_common;

#[path = "@OCORE@/native_exe_aarch64.rs"]
mod native_exe_aarch64;
#[path = "@OCORE@/native_exe_rv64.rs"]
mod native_exe_rv64;
#[path = "@OCORE@/native_exe_x86_64.rs"]
mod native_exe_x86_64;

use std::io::{self, BufRead, Write};

fn main() {
    let target = std::env::args().nth(1).expect("a target argument");
    let mut out = io::stdout().lock();
    for line in io::stdin().lock().lines() {
        let line = line.expect("read line");
        let (mut buf, mut fixups) = (Vec::new(), Vec::new());
        let result = match target.as_str() {
            "x86_64" => native_exe_x86_64::encode_instruction(&line, true, &mut buf, &mut fixups),
            "aarch64" => native_exe_aarch64::encode_instruction(&line, &mut buf, &mut fixups),
            "rv64gc" => native_exe_rv64::encode_instruction(&line, false, &mut buf, &mut fixups),
            other => panic!("unknown target {other}"),
        };
        match result {
            Ok(()) => {
                let hex: Vec<String> = buf.iter().map(|b| format!("{b:02x}")).collect();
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
