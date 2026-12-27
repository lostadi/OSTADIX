//! Reversible storage for the O10 M2 capture. See docs/O10.md.
//! The original receipt is the index. Never follow its host-side "path" fields.
use anyhow::{ensure, Context, Result};
use clap::{Parser, Subcommand};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

const PACKET: &str = "evidence/o10-m2-20261113";
const RECEIPT: &str = "copy-receipt.json";
// The receipt covers the 1,962 copied files and 31 pre-existing witness files.
// Pin the receipt itself and the six publication sidecars from the same tree.
const PUBLICATION: &[(&str, &str)] = &[
    (
        "README.md",
        "c2300e90dff130347d3d8cb8c423e44cc56b9f21e7ca479931d9f27399cf0ff7",
    ),
    (
        RECEIPT,
        "ff0f118ff76e30526465b424b6c1366317087cc4fe95bdd12010397ae3973ce7",
    ),
    (
        "documentation-render.json",
        "c9cc26152e191c82f826603960314fed51395c66b424672dc62c6c1d1f198d36",
    ),
    (
        "independent/final-packet-review.json",
        "f94744c4d4bfeae4614f91e941e38bdabaa44b2ee14b56889d6f1796845b3a46",
    ),
    (
        "publication-checks-r2.json",
        "e233be27c3682b7e87949227de9918f9ea284916e4301e014fcac629fe86f988",
    ),
    (
        "publication-language-check.json",
        "5b911a8ee3eb3e1b234f3b27ea12c0a812ccf20865084f8253b294bba6bd4290",
    ),
    (
        "publication-validation.json",
        "ffea20ac2e93f74093b6c48cf66c8995bd890237840eaf24acc7f551c75836a5",
    ),
];

#[derive(Parser)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Verify the complete packed tree against the original publication.
    Check {
        #[arg(default_value = PACKET)]
        source: PathBuf,
    },
    /// Extract the original tree into a new directory.
    Restore {
        destination: PathBuf,
        #[arg(long, default_value = PACKET)]
        source: PathBuf,
    },
    /// Create a new packed tree from a verified, fully expanded capture.
    Pack {
        source: PathBuf,
        destination: PathBuf,
    },
}

#[derive(Deserialize)]
struct Receipt {
    files: Vec<Entry>,
    existing_tracked_files_unchanged: BTreeMap<String, String>,
}

#[derive(Deserialize)]
struct Entry {
    package_relative_path: String,
    sha256: String,
    bytes: usize,
}

#[derive(Clone, Copy)]
enum Layout {
    Original,
    Packed,
}

fn inventory(root: &Path, relative: &Path, paths: &mut BTreeSet<PathBuf>) -> Result<()> {
    for child in fs::read_dir(root.join(relative))? {
        let child = child?;
        let path = relative.join(child.file_name());
        let ty = child.file_type()?;
        if ty.is_dir() {
            inventory(root, &path, paths)?;
        } else {
            ensure!(ty.is_file(), "not a regular file: {}", path.display());
            paths.insert(path);
        }
    }
    Ok(())
}

fn verified(root: &Path, name: &Path, digest: &str) -> Result<Vec<u8>> {
    let bytes = fs::read(root.join(name)).with_context(|| format!("reading {}", name.display()))?;
    ensure!(
        hex::encode(Sha256::digest(&bytes)) == digest,
        "SHA-256 mismatch for {}",
        name.display()
    );
    Ok(bytes)
}

// Pin the receipt before accepting any relative path, length or object key.
// In-memory staging keeps verification and publication on the same bytes.
struct Packet {
    files: BTreeMap<PathBuf, String>,
    blobs: BTreeMap<String, Vec<u8>>,
    shared: BTreeSet<String>,
}

impl Packet {
    fn key(&self, path: &Path, hash: &str, layout: Layout) -> PathBuf {
        if matches!(layout, Layout::Packed)
            && path.extension().is_some_and(|ext| ext == "py")
            && self.shared.contains(hash)
        {
            PathBuf::from(format!("objects/sha256/{hash}.py"))
        } else {
            path.to_owned()
        }
    }

    fn read(root: &Path, layout: Layout) -> Result<Self> {
        ensure!(root.symlink_metadata()?.is_dir(), "expected a directory");
        let mut actual = BTreeSet::new();
        inventory(root, Path::new(""), &mut actual)?;
        let mut packet = Self {
            files: BTreeMap::new(),
            blobs: BTreeMap::new(),
            shared: BTreeSet::new(),
        };
        for &(path, hash) in PUBLICATION {
            let bytes = verified(root, Path::new(path), hash)?;
            packet.files.insert(path.into(), hash.into());
            packet.blobs.insert(hash.into(), bytes);
            actual.remove(Path::new(path));
        }
        let receipt: Receipt =
            serde_json::from_slice(&packet.blobs[&packet.files[Path::new(RECEIPT)]])?;
        let mut seen = BTreeSet::new();
        for entry in &receipt.files {
            if entry.package_relative_path.ends_with(".py") && !seen.insert(&entry.sha256) {
                packet.shared.insert(entry.sha256.clone());
            }
        }
        let entries = receipt
            .files
            .into_iter()
            .map(|e| (e.package_relative_path, e.sha256, Some(e.bytes)))
            .chain(
                receipt
                    .existing_tracked_files_unchanged
                    .into_iter()
                    .map(|(p, h)| (p, h, None)),
            );
        let mut checked = BTreeSet::new();
        for (name, hash, size) in entries {
            let path = PathBuf::from(name);
            let stored = packet.key(&path, &hash, layout);
            // Verify every physical copy, even if a previous file had the same digest.
            if checked.insert(stored.clone()) {
                ensure!(actual.remove(&stored), "missing {}", stored.display());
                let bytes = verified(root, &stored, &hash)?;
                packet.blobs.insert(hash.clone(), bytes);
            }
            if let Some(n) = size {
                ensure!(
                    packet.blobs[&hash].len() == n,
                    "wrong size for {}",
                    path.display()
                );
            }
            ensure!(packet.files.insert(path, hash).is_none(), "duplicate path");
        }
        ensure!(actual.is_empty(), "unlisted file {:?}", actual.first());
        Ok(packet)
    }

    fn write(&self, destination: &Path, layout: Layout) -> Result<()> {
        // Never overwrite an existing directory or mutate a live capture.
        fs::create_dir(destination)
            .with_context(|| format!("creating new {}", destination.display()))?;
        let mut written = BTreeSet::new();
        for (path, hash) in &self.files {
            let output = destination.join(self.key(path, hash, layout));
            if written.insert(output.clone()) {
                fs::create_dir_all(output.parent().unwrap())?;
                let mut file = fs::File::create_new(&output)?;
                std::io::Write::write_all(&mut file, &self.blobs[hash])?;
            }
        }
        Self::read(destination, layout)?;
        Ok(())
    }
}

fn main() -> Result<()> {
    let (source, layout, output) = match Cli::parse().command {
        Command::Check { source } => (source, Layout::Packed, None),
        Command::Restore {
            source,
            destination,
        } => (
            source,
            Layout::Packed,
            Some((destination, Layout::Original)),
        ),
        Command::Pack {
            source,
            destination,
        } => (
            source,
            Layout::Original,
            Some((destination, Layout::Packed)),
        ),
    };
    let packet = Packet::read(&source, layout)?;
    if let Some((out, to)) = output {
        let parent = out
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        ensure!(
            !parent.canonicalize()?.starts_with(source.canonicalize()?),
            "destination inside source"
        );
        packet.write(&out, to)?;
    }
    println!(
        "Verified {} original files, {} shared Python objects",
        packet.files.len(),
        packet.shared.len()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn restore_every_original_and_repack() -> Result<()> {
        let temp = tempdir()?;
        let packed = Packet::read(Path::new(PACKET), Layout::Packed)?;
        let original = temp.path().join("original");
        let output = temp.path().join("packed");
        assert_eq!(packed.files.len(), 2000);
        assert_eq!(packed.shared.len(), 33);
        packed.write(&original, Layout::Original)?;
        assert!(packed.write(&original, Layout::Original).is_err());
        let restored = Packet::read(&original, Layout::Original)?;
        assert_eq!(restored.files, packed.files);
        assert_eq!(restored.blobs, packed.blobs);
        restored.write(&output, Layout::Packed)?;
        let mut paths = BTreeSet::new();
        inventory(&output, Path::new(""), &mut paths)?;
        assert_eq!(paths.len(), 1825);
        for path in paths {
            assert_eq!(
                fs::read(output.join(&path))?,
                fs::read(Path::new(PACKET).join(&path))?
            );
        }
        Ok(())
    }

    #[test]
    fn reject_modified_missing_shadow_and_untrusted_index() -> Result<()> {
        let temp = tempdir()?;
        let packet = Packet::read(Path::new(PACKET), Layout::Packed)?;
        let output = temp.path().join("packed");
        packet.write(&output, Layout::Packed)?;
        let (path, hash) = packet
            .files
            .iter()
            .find(|(name, hash)| packet.key(name, hash, Layout::Packed) != **name)
            .unwrap();
        let object = output.join(packet.key(path, hash, Layout::Packed));
        let expect_error = |message: &str| {
            let err = Packet::read(&output, Layout::Packed)
                .err()
                .expect("must reject");
            assert!(err.to_string().contains(message), "{err:#}");
        };
        fs::write(&object, b"changed")?;
        expect_error("SHA-256 mismatch");
        fs::remove_file(&object)?;
        expect_error("missing");
        fs::write(&object, &packet.blobs[hash])?;
        let shadow = output.join(path);
        fs::create_dir_all(shadow.parent().unwrap())?;
        fs::copy(&object, &shadow)?;
        expect_error("unlisted file");
        fs::remove_file(&shadow)?;
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&object, &shadow)?;
            expect_error("not a regular file");
            fs::remove_file(&shadow)?;
        }
        fs::write(output.join(RECEIPT), b"{}")?;
        expect_error("SHA-256 mismatch for copy-receipt.json");
        Ok(())
    }
}
