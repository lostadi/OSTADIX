// Standalone driver for the ocorec x86-64 exe encoder (native_exe_x86_64.rs),
// compiled against a minimal shim of the two types it imports. Reads one
// Intel-syntax instruction per stdin line and prints, per line:
//   OK <hex bytes> [FIX <kind>@<offset>...]   or   ERR <message>
// Used only as the device-under-test side of a differential test against
// llvm-mc; it never assembles anything itself.

mod native_exe {
    #[derive(Debug, Clone)]
    pub enum FixupKind {
        Rel32(String),
        RipRel32(String),
        Abs64(String),
    }
    #[derive(Debug, Clone)]
    pub struct Fixup {
        pub at: usize,
        pub kind: FixupKind,
    }
}

#[allow(dead_code)]
#[path = "@ENCODER_PATH@"]
mod native_exe_x86_64;

use std::io::{self, BufRead, Write};

fn main() {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = stdout.lock();
    for line in stdin.lock().lines() {
        let line = line.expect("read line");
        let mut buf = Vec::new();
        let mut fixups = Vec::new();
        match native_exe_x86_64::encode_instruction(&line, &mut buf, &mut fixups) {
            Ok(()) => {
                let hex: Vec<String> = buf.iter().map(|b| format!("{:02x}", b)).collect();
                let mut text = format!("OK {}", hex.join(" "));
                for f in &fixups {
                    let kind = match &f.kind {
                        native_exe::FixupKind::Rel32(s) => format!("rel32:{}", s),
                        native_exe::FixupKind::RipRel32(s) => format!("riprel32:{}", s),
                        native_exe::FixupKind::Abs64(s) => format!("abs64:{}", s),
                    };
                    text.push_str(&format!(" FIX {}@{}", kind, f.at));
                }
                writeln!(out, "{}", text).unwrap();
            }
            Err(e) => {
                writeln!(out, "ERR {}", e.replace('\n', " ")).unwrap();
            }
        }
    }
}
