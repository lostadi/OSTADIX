//! Share Cargo's WASI intermediates, never a caller-visible output directory.
//! Cargo locks the build directory and populates each private target directory
//! before returning. A different build cannot race the final artifact copy.
use anyhow::{bail, Result};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

#[cfg(unix)]
fn private_cache(base: &Path) -> Result<PathBuf> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};
    let root = base.join("olangc-wasi-v1");
    let uid = unsafe { libc::geteuid() };
    // A shared parent could replace the cache even if the leaf is private.
    for ancestor in base.ancestors() {
        match fs::symlink_metadata(ancestor) {
            Ok(m) if m.is_dir() && m.uid() == uid && m.mode() & 0o022 == 0 => break,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            _ => bail!("unsafe cache parent {}", ancestor.display()),
        }
    }
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&root)?;
    let m = fs::symlink_metadata(&root)?;
    if !m.is_dir() || m.uid() != uid || m.mode() & 0o077 != 0 {
        bail!("WASI cache is not owner-private: {}", root.display());
    }
    Ok(root)
}

fn cache_root() -> Option<PathBuf> {
    #[cfg(unix)]
    if std::env::var_os("OSTADIX_WASM_CACHE").as_deref() != Some(std::ffi::OsStr::new("off")) {
        let absolute = |name| {
            std::env::var_os(name)
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
        };
        let base =
            absolute("XDG_CACHE_HOME").or_else(|| absolute("HOME").map(|h| h.join(".cache")))?;
        match private_cache(&base) {
            Ok(root) => return Some(root),
            Err(error) => eprintln!("olangc: using a disposable WASI build: {error}"),
        }
    }
    None
}

// A freshly materialized crate always has new mtimes, even for unchanged
// source. Bind exact relative paths and bytes before normalizing mtimes on
// these private copies only. Unknown/new runtime files invalidate the runtime.
// The binary includes the .O source, grants, generated main and adapter set.
fn identities(root: &Path) -> Result<(String, String)> {
    let mut runtime = Sha256::new();
    let mut program = Sha256::new();
    let mut pending = vec![root.to_owned()];
    while let Some(dir) = pending.pop() {
        let mut entries = fs::read_dir(dir)?.collect::<std::io::Result<Vec<_>>>()?;
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let path = entry.path();
            let ty = entry.file_type()?;
            if ty.is_dir() {
                pending.push(path);
                continue;
            }
            if !ty.is_file() {
                bail!("unexpected generated input: {}", path.display());
            }
            let name = path.strip_prefix(root)?;
            let hash = if name == Path::new("src/program.O")
                || name == Path::new("src/main.rs")
                || name.starts_with("src/shims")
                || name == Path::new("Cargo.toml")
            {
                &mut program
            } else {
                &mut runtime
            };
            let name = name.as_os_str().as_encoded_bytes();
            let bytes = fs::read(&path)?;
            for field in [name, &bytes] {
                hash.update((field.len() as u64).to_le_bytes());
                hash.update(field);
            }
            fs::File::options()
                .write(true)
                .open(path)?
                .set_modified(std::time::UNIX_EPOCH)?;
        }
    }
    Ok((
        hex::encode(runtime.finalize()),
        hex::encode(program.finalize()),
    ))
}

pub(super) fn configure(command: &mut Command, build_dir: &Path, bin: &str) -> Result<()> {
    let Some(cache) = cache_root() else {
        command.args([
            "build",
            "--release",
            "--locked",
            "--target",
            "wasm32-wasip1",
        ]);
        return Ok(());
    };
    let (runtime, program) = identities(build_dir)?;
    // A bin-only rustc flag makes the embedded program part of Cargo's
    // fingerprint without invalidating the runtime library and dependencies.
    let dir = cache.join(runtime);
    eprintln!("olangc: WASI Cargo build cache {}", dir.display());
    command
        .env("CARGO_BUILD_BUILD_DIR", dir)
        .args([
            "rustc",
            "--release",
            "--locked",
            "--target",
            "wasm32-wasip1",
        ])
        .arg(format!("--bin={bin}"))
        .args(["--", "--cfg"])
        .arg(format!("ostadix_program_{program}"));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wasm_cache_distinguishes_program_grants_adapters_and_runtime() -> Result<()> {
        let d = tempfile::tempdir()?;
        let root = d.path();
        fs::create_dir_all(root.join("src/shims"))?;
        fs::write(root.join("src/lib.rs"), "lib1")?;
        fs::write(root.join("src/program.O"), "first")?;
        let a = identities(root)?;
        fs::write(root.join("src/program.O"), "first")?;
        assert_eq!(identities(root)?, a);
        let mut prev = a.clone();
        for (path, value) in [
            ("src/program.O", "other"),
            ("src/main.rs", "grant"),
            ("src/shims/test", "adapter"),
            ("Cargo.toml", "manifest"),
        ] {
            fs::write(root.join(path), value)?;
            let current = identities(root)?;
            assert_eq!(a.0, current.0);
            assert_ne!(prev.1, current.1);
            prev = current;
        }
        fs::write(root.join("src/lib.rs"), "lib2")?;
        assert_ne!(identities(root)?.0, a.0);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn wasm_cache_rejects_shared_or_symlinked_root() -> Result<()> {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let d = tempfile::tempdir()?;
        // The inherited umask may create group-writable temporary directories.
        // Exercise both parent states before testing the cache leaf.
        fs::set_permissions(d.path(), fs::Permissions::from_mode(0o770))?;
        assert!(private_cache(d.path()).is_err());
        fs::set_permissions(d.path(), fs::Permissions::from_mode(0o700))?;
        let cache = private_cache(d.path())?;
        fs::set_permissions(&cache, fs::Permissions::from_mode(0o755))?;
        assert!(private_cache(d.path()).is_err());
        fs::remove_dir(&cache)?;
        symlink(d.path(), &cache)?;
        assert!(private_cache(d.path()).is_err());
        Ok(())
    }
}
