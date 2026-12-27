//! `ostadix`: the `o` front door under a name that `cargo install` can place.
//!
//! Cargo cannot install a command named `o` next to `O`, because a
//! case-insensitive disk holds only one of them. Some distributions also ship
//! another program as `/usr/bin/o`. This program hands over to the `o-cli`
//! installed beside it, so both names run the same executable.

use std::env;
use std::path::PathBuf;
use std::process::Command;

use anyhow::{Context, Result};

fn front_door() -> Result<PathBuf> {
    let current = env::current_exe().context("could not locate this executable")?;
    let name = format!("o-cli{}", env::consts::EXE_SUFFIX);
    // A package manager may expose only a link to this file. Look beside the
    // path that was started, then beside the file it leads to.
    let resolved = current.canonicalize().ok();
    [Some(current), resolved]
        .into_iter()
        .flatten()
        .map(|path| path.with_file_name(&name))
        .find(|path| path.is_file())
        .with_context(|| {
            format!("{name} is not installed beside ostadix; reinstall both with `cargo install ostadix` or ./setup.sh")
        })
}

fn run() -> Result<()> {
    let path = front_door()?;
    let mut command = Command::new(&path);
    command.args(env::args_os().skip(1));
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        Err(command.exec()).with_context(|| format!("could not execute {}", path.display()))
    }
    #[cfg(not(unix))]
    {
        let status = command
            .status()
            .with_context(|| format!("could not execute {}", path.display()))?;
        std::process::exit(status.code().unwrap_or(1));
    }
}

fn main() {
    if let Err(error) = run() {
        eprintln!("ostadix: {error:#}");
        std::process::exit(1);
    }
}
