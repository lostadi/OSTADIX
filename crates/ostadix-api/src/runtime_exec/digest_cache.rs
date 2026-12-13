//! Private per-user cache of direct-launcher SHA-256 digests.
//!
//! [`crate::runtime_exec`] hashes every selected launcher so the executable
//! manifest names the exact bytes a block runs. On Unix a capture already
//! binds the launcher's file identity (device, inode, size, mode, mtime and
//! ctime) and rechecks it immediately before each spawn; a byte rewrite that
//! keeps that identity is the documented blind spot. This cache carries the
//! same guarantee across `O` processes, so a large single-file runtime such as
//! a static Node.js build is read once per identity instead of on every run.
//!
//! A digest is reused only when the canonical path and every identity field
//! equal the stored entry. A digest is stored only after the capture has
//! re-verified the identity after hashing, and only when the file's newest
//! timestamp is at least [`SETTLED_MARGIN`] older than the moment hashing
//! started, so a file written within the timestamp granularity of its hash is
//! never cached. Entries live in a directory owned by the effective user with
//! mode 0700, as regular files owned by that user with mode 0600 and a single
//! link; anything else is ignored. The cache creates a missing directory with
//! mode 0700, and only when the nearest existing ancestor belongs to the
//! effective user, so a process running as another user (for example under
//! `sudo` with `HOME` preserved) never creates directories in this user's
//! tree. It never changes the mode of a directory that already exists. Every
//! failure is a cache miss: the cache never fails or alters a capture.
//!
//! The cache is never pruned. It holds one entry of under 1 KiB per canonical
//! launcher path it has recorded, plus any temporary file an interrupted write
//! left behind.
//!
//! `O_EXECUTABLE_DIGEST_CACHE=off` (also `0`, `false` or `no`) disables reads
//! and writes. `O_EXECUTABLE_DIGEST_CACHE_DIR` names the directory and must be
//! absolute; otherwise it is `$XDG_CACHE_HOME/o-lang/executable-digests` or
//! `$HOME/.cache/o-lang/executable-digests`. There is no shared temporary
//! fallback.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
#[cfg(unix)]
use sha2::{Digest, Sha256};

use super::{path_identity, ExecutableFileIdentityV1};

const EXECUTABLE_DIGEST_CACHE_SCHEMA_V1: &str = "ostadix.executable-digest-cache/v1";
const EXECUTABLE_DIGEST_CACHE_ENV: &str = "O_EXECUTABLE_DIGEST_CACHE";
const EXECUTABLE_DIGEST_CACHE_DIR_ENV: &str = "O_EXECUTABLE_DIGEST_CACHE_DIR";

/// Minimum age of a file's newest timestamp, measured from the moment hashing
/// started, before its digest may be persisted. Two seconds covers the
/// coarsest common timestamp granularity (FAT); Linux stamps files at
/// clock-tick granularity.
const SETTLED_MARGIN: Duration = Duration::from_secs(2);

#[cfg(unix)]
const MAX_ENTRY_BYTES: u64 = 16 * 1024;

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DigestCacheEntryV1 {
    schema: String,
    /// `path_identity` of the canonical launcher target.
    canonical_path: String,
    identity: ExecutableFileIdentityV1,
    hashed_at_seconds: i64,
    hashed_at_nanoseconds: i64,
    sha256: String,
}

#[derive(Clone, Debug)]
pub(super) struct ExecutableDigestCache {
    dir: PathBuf,
    settled_margin: Duration,
}

impl ExecutableDigestCache {
    /// The cache the environment selects, or `None` when it is disabled or no
    /// absolute per-user location is known. This crate's own unit tests never
    /// touch the caller's real cache; integration tests and other crates that
    /// link this library use whatever the environment selects, so a hermetic
    /// run sets `O_EXECUTABLE_DIGEST_CACHE=off`.
    pub(super) fn from_env() -> Option<Self> {
        if cfg!(test) || !cfg!(unix) {
            return None;
        }
        cache_dir_from(|key| std::env::var_os(key)).map(Self::at)
    }

    pub(super) fn at(dir: PathBuf) -> Self {
        Self {
            dir,
            settled_margin: SETTLED_MARGIN,
        }
    }

    #[cfg(test)]
    pub(super) fn with_settled_margin(mut self, settled_margin: Duration) -> Self {
        self.settled_margin = settled_margin;
        self
    }

    /// The digest persisted for exactly this canonical path and identity.
    pub(super) fn lookup(
        &self,
        canonical_path: &Path,
        identity: &ExecutableFileIdentityV1,
    ) -> Option<String> {
        let entry = self.read_entry(canonical_path)?;
        let valid = entry.schema == EXECUTABLE_DIGEST_CACHE_SCHEMA_V1
            && entry.canonical_path == path_identity(canonical_path)
            && &entry.identity == identity
            && is_sha256_hex(&entry.sha256)
            && settled(
                identity,
                entry.hashed_at_seconds,
                entry.hashed_at_nanoseconds,
                self.settled_margin,
            );
        valid.then_some(entry.sha256)
    }

    /// Persist a digest the caller computed from the opened file after
    /// `hashing_started` and re-verified against `identity` afterwards. A
    /// digest of a file that was not yet settled when hashing started is
    /// dropped. Write failures are ignored.
    pub(super) fn remember(
        &self,
        canonical_path: &Path,
        identity: &ExecutableFileIdentityV1,
        sha256: &str,
        hashing_started: SystemTime,
    ) {
        let Some((seconds, nanoseconds)) = unix_time(hashing_started) else {
            return;
        };
        if !is_sha256_hex(sha256) || !settled(identity, seconds, nanoseconds, self.settled_margin) {
            return;
        }
        let entry = DigestCacheEntryV1 {
            schema: EXECUTABLE_DIGEST_CACHE_SCHEMA_V1.to_string(),
            canonical_path: path_identity(canonical_path),
            identity: identity.clone(),
            hashed_at_seconds: seconds,
            hashed_at_nanoseconds: nanoseconds,
            sha256: sha256.to_string(),
        };
        let Ok(bytes) = serde_json::to_vec(&entry) else {
            return;
        };
        let _ = self.write_entry(canonical_path, &bytes);
    }

    #[cfg(unix)]
    fn entry_path(&self, canonical_path: &Path) -> PathBuf {
        self.dir
            .join(format!("{}.json", entry_stem(canonical_path)))
    }

    #[cfg(unix)]
    fn read_entry(&self, canonical_path: &Path) -> Option<DigestCacheEntryV1> {
        use std::io::Read;
        use std::os::unix::fs::OpenOptionsExt;

        if !private_directory(&self.dir) {
            return None;
        }
        // O_NONBLOCK: a FIFO at the entry path must not stall the capture
        // before the regular-file check below rejects it.
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(self.entry_path(canonical_path))
            .ok()?;
        let metadata = file.metadata().ok()?;
        if !private_entry(&metadata) || metadata.len() > MAX_ENTRY_BYTES {
            return None;
        }
        let mut bytes = Vec::new();
        file.take(MAX_ENTRY_BYTES + 1)
            .read_to_end(&mut bytes)
            .ok()?;
        if bytes.len() as u64 > MAX_ENTRY_BYTES {
            return None;
        }
        serde_json::from_slice(&bytes).ok()
    }

    #[cfg(not(unix))]
    fn read_entry(&self, _canonical_path: &Path) -> Option<DigestCacheEntryV1> {
        None
    }

    #[cfg(unix)]
    fn write_entry(&self, canonical_path: &Path, bytes: &[u8]) -> std::io::Result<()> {
        use std::io::Write;
        use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};

        if !nearest_existing_ancestor_owned_by(&self.dir, effective_uid()) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "executable digest cache directory is not in this user's tree",
            ));
        }
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&self.dir)?;
        // Only a directory this user owns with mode 0700, never a symlink, is
        // written; an existing directory keeps whatever mode it has.
        if !private_directory(&self.dir) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "executable digest cache directory is not private to this user",
            ));
        }
        let final_path = self.entry_path(canonical_path);
        let temporary = self.dir.join(format!(
            ".{}.{}.{}.tmp",
            entry_stem(canonical_path),
            std::process::id(),
            next_temporary_suffix()
        ));
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&temporary)?;
        // The umask may have narrowed the requested mode.
        let mut written = file
            .set_permissions(std::fs::Permissions::from_mode(0o600))
            .and_then(|()| file.write_all(bytes));
        drop(file);
        if written.is_ok() {
            written = std::fs::rename(&temporary, &final_path);
        }
        if written.is_err() {
            // Only the file this call created is removed.
            let _ = std::fs::remove_file(&temporary);
        }
        written
    }

    #[cfg(not(unix))]
    fn write_entry(&self, _canonical_path: &Path, _bytes: &[u8]) -> std::io::Result<()> {
        Ok(())
    }
}

fn cache_dir_from(lookup: impl Fn(&str) -> Option<OsString>) -> Option<PathBuf> {
    if let Some(setting) = lookup(EXECUTABLE_DIGEST_CACHE_ENV) {
        let setting = setting.to_string_lossy().trim().to_ascii_lowercase();
        if matches!(setting.as_str(), "0" | "off" | "false" | "no") {
            return None;
        }
    }
    if let Some(dir) = lookup(EXECUTABLE_DIGEST_CACHE_DIR_ENV).filter(|value| !value.is_empty()) {
        // An explicit location that is not absolute disables the cache rather
        // than silently falling back to another directory.
        return absolute(dir);
    }
    if let Some(cache_home) = lookup("XDG_CACHE_HOME").and_then(absolute) {
        return Some(cache_home.join("o-lang").join("executable-digests"));
    }
    lookup("HOME").and_then(absolute).map(|home| {
        home.join(".cache")
            .join("o-lang")
            .join("executable-digests")
    })
}

fn absolute(value: OsString) -> Option<PathBuf> {
    Some(PathBuf::from(value)).filter(|path| path.is_absolute())
}

#[cfg(unix)]
fn entry_stem(canonical_path: &Path) -> String {
    let mut hash = Sha256::new();
    hash.update(EXECUTABLE_DIGEST_CACHE_SCHEMA_V1.as_bytes());
    hash.update([0_u8]);
    hash.update(path_identity(canonical_path).as_bytes());
    hex::encode(hash.finalize())
}

fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn unix_time(time: SystemTime) -> Option<(i64, i64)> {
    let elapsed = time.duration_since(UNIX_EPOCH).ok()?;
    Some((
        i64::try_from(elapsed.as_secs()).ok()?,
        i64::from(elapsed.subsec_nanos()),
    ))
}

fn nanoseconds_since_epoch(seconds: i64, nanoseconds: i64) -> i128 {
    i128::from(seconds) * 1_000_000_000 + i128::from(nanoseconds)
}

/// Whether hashing began at least `margin` after the file's newest timestamp.
fn settled(
    identity: &ExecutableFileIdentityV1,
    hashed_at_seconds: i64,
    hashed_at_nanoseconds: i64,
    margin: Duration,
) -> bool {
    if !(0..1_000_000_000).contains(&hashed_at_nanoseconds) {
        return false;
    }
    let newest = nanoseconds_since_epoch(identity.mtime_seconds, identity.mtime_nanoseconds).max(
        nanoseconds_since_epoch(identity.ctime_seconds, identity.ctime_nanoseconds),
    );
    let hashed_at = nanoseconds_since_epoch(hashed_at_seconds, hashed_at_nanoseconds);
    let Ok(margin) = i128::try_from(margin.as_nanos()) else {
        return false;
    };
    hashed_at - newest >= margin
}

#[cfg(unix)]
fn effective_uid() -> u32 {
    // SAFETY: geteuid has no preconditions and cannot fail.
    unsafe { libc::geteuid() }
}

/// Whether the deepest existing path among `dir` and its ancestors is owned by
/// `uid`, without following a final symlink.
#[cfg(unix)]
fn nearest_existing_ancestor_owned_by(dir: &Path, uid: u32) -> bool {
    use std::os::unix::fs::MetadataExt;
    dir.ancestors()
        .find_map(|ancestor| std::fs::symlink_metadata(ancestor).ok())
        .is_some_and(|metadata| metadata.uid() == uid)
}

#[cfg(unix)]
fn private_directory(dir: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    std::fs::symlink_metadata(dir).is_ok_and(|metadata| {
        metadata.is_dir() && metadata.uid() == effective_uid() && metadata.mode() & 0o777 == 0o700
    })
}

#[cfg(unix)]
fn private_entry(metadata: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    metadata.is_file()
        && metadata.uid() == effective_uid()
        && metadata.mode() & 0o777 == 0o600
        && metadata.nlink() == 1
}

#[cfg(unix)]
fn next_temporary_suffix() -> u64 {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::os::unix::fs::PermissionsExt;

    const DIGEST: &str = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";

    fn identity() -> ExecutableFileIdentityV1 {
        ExecutableFileIdentityV1 {
            device: 7,
            inode: 11,
            size: 4096,
            mode: 0o100755,
            mtime_seconds: 1_000,
            mtime_nanoseconds: 5,
            ctime_seconds: 1_000,
            ctime_nanoseconds: 9,
        }
    }

    fn after_unix_epoch(seconds: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(seconds)
    }

    fn cache_in(root: &tempfile::TempDir) -> ExecutableDigestCache {
        ExecutableDigestCache::at(root.path().join("digests"))
    }

    fn launcher() -> PathBuf {
        PathBuf::from("/opt/runtime/bin/node")
    }

    #[test]
    fn remembered_digest_is_reused_for_the_identical_identity() {
        let root = tempfile::tempdir().unwrap();
        let cache = cache_in(&root);
        assert_eq!(cache.lookup(&launcher(), &identity()), None);

        cache.remember(&launcher(), &identity(), DIGEST, after_unix_epoch(1_010));

        assert_eq!(
            cache.lookup(&launcher(), &identity()).as_deref(),
            Some(DIGEST)
        );
        let directory = fs_mode(&root.path().join("digests"));
        assert_eq!(directory, 0o700);
        assert_eq!(fs_mode(&cache.entry_path(&launcher())), 0o600);
    }

    #[test]
    fn any_identity_change_is_a_miss() {
        let root = tempfile::tempdir().unwrap();
        let cache = cache_in(&root);
        cache.remember(&launcher(), &identity(), DIGEST, after_unix_epoch(1_010));

        let mutations: [fn(&mut ExecutableFileIdentityV1); 8] = [
            |identity| identity.device += 1,
            |identity| identity.inode += 1,
            |identity| identity.size += 1,
            |identity| identity.mode ^= 0o100,
            |identity| identity.mtime_seconds -= 1,
            |identity| identity.mtime_nanoseconds += 1,
            |identity| identity.ctime_seconds -= 1,
            |identity| identity.ctime_nanoseconds += 1,
        ];
        for mutate in mutations {
            let mut changed = identity();
            mutate(&mut changed);
            assert_eq!(cache.lookup(&launcher(), &changed), None, "{changed:?}");
        }
        assert_eq!(
            cache.lookup(&launcher(), &identity()).as_deref(),
            Some(DIGEST)
        );
    }

    #[test]
    fn digest_is_bound_to_its_canonical_path() {
        let root = tempfile::tempdir().unwrap();
        let cache = cache_in(&root);
        let other = PathBuf::from("/opt/runtime/bin/nodejs");
        cache.remember(&launcher(), &identity(), DIGEST, after_unix_epoch(1_010));

        assert_eq!(cache.lookup(&other, &identity()), None);

        // An entry copied under another path's name still names its own path.
        std::fs::copy(cache.entry_path(&launcher()), cache.entry_path(&other)).unwrap();
        std::fs::set_permissions(
            cache.entry_path(&other),
            std::fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        assert_eq!(cache.lookup(&other, &identity()), None);
    }

    #[test]
    fn unsettled_files_are_never_cached() {
        let root = tempfile::tempdir().unwrap();
        let cache = cache_in(&root);
        // Hashing started one second after the newest timestamp: inside the
        // two-second margin, so a same-tick rewrite could have gone unseen.
        cache.remember(&launcher(), &identity(), DIGEST, after_unix_epoch(1_001));
        assert!(!cache.entry_path(&launcher()).exists());
        assert_eq!(cache.lookup(&launcher(), &identity()), None);

        // A clock before the file's timestamps is no better.
        cache.remember(&launcher(), &identity(), DIGEST, after_unix_epoch(900));
        assert!(!cache.entry_path(&launcher()).exists());

        cache.remember(&launcher(), &identity(), DIGEST, after_unix_epoch(1_003));
        assert_eq!(
            cache.lookup(&launcher(), &identity()).as_deref(),
            Some(DIGEST)
        );
    }

    #[test]
    fn malformed_digests_are_neither_stored_nor_returned() {
        let root = tempfile::tempdir().unwrap();
        let cache = cache_in(&root);
        let uppercase = DIGEST.to_uppercase();
        let too_long = format!("{DIGEST}00");
        for digest in ["", "abc", uppercase.as_str(), too_long.as_str()] {
            cache.remember(&launcher(), &identity(), digest, after_unix_epoch(1_010));
            assert!(!cache.entry_path(&launcher()).exists(), "{digest}");
        }

        cache.remember(&launcher(), &identity(), DIGEST, after_unix_epoch(1_010));
        let entry_path = cache.entry_path(&launcher());
        let stored = std::fs::read_to_string(&entry_path).unwrap();
        for (replacement, label) in [
            (stored.replace(DIGEST, &uppercase), "uppercase digest"),
            (
                stored.replace(EXECUTABLE_DIGEST_CACHE_SCHEMA_V1, "ostadix.other/v1"),
                "foreign schema",
            ),
            (stored.replacen('{', "{\"extra\":1,", 1), "unknown field"),
            ("not json".to_string(), "garbage"),
            (String::new(), "empty"),
            // Valid JSON, but past the size cap.
            (format!("{stored}{}", " ".repeat(16 * 1024)), "oversized"),
            (
                with_field(&stored, "hashed_at_seconds", 1_001),
                "stored hash time inside the margin",
            ),
            (
                with_field(&stored, "hashed_at_nanoseconds", 1_000_000_000),
                "stored nanoseconds out of range",
            ),
            (
                with_field(&stored, "hashed_at_nanoseconds", -1),
                "negative stored nanoseconds",
            ),
        ] {
            std::fs::write(&entry_path, replacement).unwrap();
            assert_eq!(cache.lookup(&launcher(), &identity()), None, "{label}");
        }
    }

    #[test]
    fn storage_that_is_not_private_is_ignored() {
        let root = tempfile::tempdir().unwrap();
        let cache = cache_in(&root);
        cache.remember(&launcher(), &identity(), DIGEST, after_unix_epoch(1_010));
        let entry_path = cache.entry_path(&launcher());
        let directory = root.path().join("digests");

        std::fs::set_permissions(&entry_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(cache.lookup(&launcher(), &identity()), None);
        std::fs::set_permissions(&entry_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(cache.lookup(&launcher(), &identity()).is_some());

        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(cache.lookup(&launcher(), &identity()), None);
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();

        // A hard-linked entry could be rewritten through its other name.
        let alias = directory.join("alias.json");
        std::fs::hard_link(&entry_path, &alias).unwrap();
        assert_eq!(cache.lookup(&launcher(), &identity()), None);
        std::fs::remove_file(&alias).unwrap();
        assert!(cache.lookup(&launcher(), &identity()).is_some());

        // A symlinked entry is not followed.
        let real = directory.join("real.json");
        std::fs::rename(&entry_path, &real).unwrap();
        std::os::unix::fs::symlink(&real, &entry_path).unwrap();
        assert_eq!(cache.lookup(&launcher(), &identity()), None);
    }

    #[test]
    fn an_existing_directory_that_is_not_private_is_left_alone() {
        let root = tempfile::tempdir().unwrap();
        let directory = root.path().join("digests");
        std::fs::create_dir(&directory).unwrap();
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o755)).unwrap();
        let cache = ExecutableDigestCache::at(directory.clone());

        cache.remember(&launcher(), &identity(), DIGEST, after_unix_epoch(1_010));
        assert_eq!(fs_mode(&directory), 0o755);
        assert_eq!(std::fs::read_dir(&directory).unwrap().count(), 0);
        assert_eq!(cache.lookup(&launcher(), &identity()), None);
    }

    #[test]
    fn a_symlinked_cache_directory_is_not_used() {
        let root = tempfile::tempdir().unwrap();
        let real = root.path().join("real");
        std::fs::create_dir(&real).unwrap();
        std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o700)).unwrap();
        let linked = root.path().join("linked");
        std::os::unix::fs::symlink(&real, &linked).unwrap();
        let cache = ExecutableDigestCache::at(linked);

        cache.remember(&launcher(), &identity(), DIGEST, after_unix_epoch(1_010));
        assert_eq!(std::fs::read_dir(&real).unwrap().count(), 0);
        assert_eq!(cache.lookup(&launcher(), &identity()), None);
    }

    #[test]
    fn environment_selects_or_disables_the_cache() {
        fn select(pairs: &[(&str, &str)]) -> Option<PathBuf> {
            let env: HashMap<String, OsString> = pairs
                .iter()
                .map(|(key, value)| (key.to_string(), OsString::from(value)))
                .collect();
            cache_dir_from(|key| env.get(key).cloned())
        }

        assert_eq!(
            select(&[("HOME", "/home/lee")]),
            Some(PathBuf::from("/home/lee/.cache/o-lang/executable-digests"))
        );
        assert_eq!(
            select(&[("HOME", "/home/lee"), ("XDG_CACHE_HOME", "/var/cache/lee")]),
            Some(PathBuf::from("/var/cache/lee/o-lang/executable-digests"))
        );
        assert_eq!(
            select(&[("HOME", "/home/lee"), ("XDG_CACHE_HOME", "relative")]),
            Some(PathBuf::from("/home/lee/.cache/o-lang/executable-digests"))
        );
        assert_eq!(
            select(&[
                ("HOME", "/home/lee"),
                (EXECUTABLE_DIGEST_CACHE_DIR_ENV, "/srv/digests")
            ]),
            Some(PathBuf::from("/srv/digests"))
        );
        assert_eq!(
            select(&[
                ("HOME", "/home/lee"),
                (EXECUTABLE_DIGEST_CACHE_DIR_ENV, "digests")
            ]),
            None
        );
        for off in ["off", "0", "false", "no", " OFF "] {
            assert_eq!(
                select(&[("HOME", "/home/lee"), (EXECUTABLE_DIGEST_CACHE_ENV, off)]),
                None,
                "{off}"
            );
        }
        assert!(select(&[("HOME", "/home/lee"), (EXECUTABLE_DIGEST_CACHE_ENV, "on")]).is_some());
        assert_eq!(select(&[]), None);
        assert_eq!(select(&[("HOME", "relative/home")]), None);
    }

    #[test]
    fn directories_are_created_only_in_the_effective_users_tree() {
        let root = tempfile::tempdir().unwrap();
        let missing = root.path().join("a").join("b").join("digests");
        let uid = effective_uid();
        assert!(nearest_existing_ancestor_owned_by(&missing, uid));
        assert!(!nearest_existing_ancestor_owned_by(
            &missing,
            uid.wrapping_add(1)
        ));
        assert!(nearest_existing_ancestor_owned_by(root.path(), uid));
    }

    fn with_field(entry: &str, field: &str, value: i64) -> String {
        let mut json: serde_json::Value = serde_json::from_str(entry).unwrap();
        json[field] = serde_json::Value::from(value);
        serde_json::to_string(&json).unwrap()
    }

    fn fs_mode(path: &Path) -> u32 {
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777
    }
}
