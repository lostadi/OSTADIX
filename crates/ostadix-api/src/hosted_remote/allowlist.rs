//! The allowlist epoch and the leaf allowlist.
//!
//! Client certificates issued before the epoch were never recorded anywhere,
//! so they stay admitted until they expire. Leaves issued after the epoch must
//! be held by an active peer record (`trust.json`). The decision type is
//! consumed by the mTLS client verifier.

use std::collections::HashSet;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use sha2::{Digest, Sha256};

use super::lan::{read_regular_file, StoredLanPeerPathsV1};
use super::trust::{read_peer_trust, TrustState};

/// File in the PKI directory, beside the pairing CA, holding one RFC 3339 UTC
/// timestamp line.
pub const ALLOWLIST_EPOCH_FILE: &str = "allowlist-epoch";

/// Days since 1970-01-01 for a proleptic Gregorian civil date.
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let year_of_era = year.rem_euclid(400);
    let month_index = (month + 9) % 12;
    let day_of_year = (153 * month_index + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

/// Civil date for days since 1970-01-01.
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let shifted = days + 719_468;
    let era = shifted.div_euclid(146_097);
    let day_of_era = shifted.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

/// Format as `YYYY-MM-DDTHH:MM:SSZ`, truncated to whole seconds.
pub fn format_rfc3339_utc(time: SystemTime) -> Result<String> {
    let seconds = time
        .duration_since(UNIX_EPOCH)
        .context("allowlist epoch precedes the Unix epoch")?
        .as_secs() as i64;
    let (year, month, day) = civil_from_days(seconds.div_euclid(86_400));
    let in_day = seconds.rem_euclid(86_400);
    Ok(format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        in_day / 3_600,
        in_day % 3_600 / 60,
        in_day % 60
    ))
}

/// Parse exactly `YYYY-MM-DDTHH:MM:SSZ`.
fn parse_rfc3339_utc(text: &str) -> Result<SystemTime> {
    let bytes = text.as_bytes();
    let shape_ok = bytes.len() == 20
        && bytes[4] == b'-'
        && bytes[7] == b'-'
        && bytes[10] == b'T'
        && bytes[13] == b':'
        && bytes[16] == b':'
        && bytes[19] == b'Z'
        && bytes
            .iter()
            .enumerate()
            .all(|(i, b)| matches!(i, 4 | 7 | 10 | 13 | 16 | 19) || b.is_ascii_digit());
    if !shape_ok {
        bail!("`{text}` is not an RFC 3339 UTC timestamp (YYYY-MM-DDTHH:MM:SSZ)");
    }
    let field = |range: std::ops::Range<usize>| -> i64 { text[range].parse().unwrap() };
    let (year, month, day) = (field(0..4), field(5..7), field(8..10));
    let (hour, minute, second) = (field(11..13), field(14..16), field(17..19));
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 59
    {
        bail!("`{text}` has an out-of-range field");
    }
    let days = days_from_civil(year, month, day);
    if civil_from_days(days) != (year, month, day) {
        bail!("`{text}` is not a calendar date");
    }
    let seconds = days * 86_400 + hour * 3_600 + minute * 60 + second;
    if seconds < 0 {
        bail!("`{text}` precedes the Unix epoch");
    }
    Ok(UNIX_EPOCH + Duration::from_secs(seconds as u64))
}

/// Directories directly under `peers_root`. A missing root is empty.
fn peer_directories(peers_root: &Path) -> Result<Vec<std::path::PathBuf>> {
    let entries = match fs::read_dir(peers_root) {
        Ok(entries) => entries,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => {
            return Err(error)
                .with_context(|| format!("failed to list peers `{}`", peers_root.display()))
        }
    };
    let mut directories = Vec::new();
    for entry in entries {
        let entry =
            entry.with_context(|| format!("failed to list peers `{}`", peers_root.display()))?;
        if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            directories.push(entry.path());
        }
    }
    directories.sort();
    Ok(directories)
}

fn any_trust_sidecar(peers_root: &Path) -> Result<bool> {
    for directory in peer_directories(peers_root)? {
        if fs::symlink_metadata(directory.join("trust.json")).is_ok() {
            return Ok(true);
        }
    }
    Ok(false)
}

fn read_epoch_file(path: &Path) -> Result<SystemTime> {
    let bytes = read_regular_file(path, "allowlist epoch")?;
    let text = String::from_utf8(bytes)
        .with_context(|| format!("allowlist epoch `{}` is not UTF-8", path.display()))?;
    parse_rfc3339_utc(text.trim())
        .with_context(|| format!("invalid allowlist epoch `{}`", path.display()))
}

/// How the epoch file reached its final name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EpochInstall {
    /// `renameat2(RENAME_NOREPLACE)`: atomic, first writer wins.
    NoReplace,
    /// `hard_link`: atomic, first writer wins.
    HardLink,
    /// Check, then `rename`: atomic for readers, but a racing writer can
    /// replace the file with an equally complete one.
    Rename,
    /// Another writer's complete file was already in place.
    Lost,
}

/// `renameat2(tmp, path, RENAME_NOREPLACE)`. `Ok(Some(true))` installed,
/// `Ok(Some(false))` the target exists, `Ok(None)` unsupported here.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn rename_noreplace(from: &Path, to: &Path) -> std::io::Result<Option<bool>> {
    use std::os::unix::ffi::OsStrExt;
    let cstr = |path: &Path| {
        std::ffi::CString::new(path.as_os_str().as_bytes())
            .map_err(|_| std::io::Error::from(ErrorKind::InvalidInput))
    };
    let (from, to) = (cstr(from)?, cstr(to)?);
    // SAFETY: both pointers are valid NUL-terminated strings for the call.
    let result = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::AT_FDCWD,
            from.as_ptr(),
            libc::AT_FDCWD,
            to.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if result == 0 {
        return Ok(Some(true));
    }
    let error = std::io::Error::last_os_error();
    match error.raw_os_error() {
        Some(libc::EEXIST) => Ok(Some(false)),
        Some(libc::ENOSYS) | Some(libc::EINVAL) | Some(libc::EPERM) => Ok(None),
        _ => Err(error),
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn rename_noreplace(_from: &Path, _to: &Path) -> std::io::Result<Option<bool>> {
    Ok(None)
}

/// Write the epoch line to a fsynced temporary file in `pki_dir`, then move it
/// into place without replacing an existing file, so the first writer wins and
/// a reader never sees a partial file. Order: `renameat2(RENAME_NOREPLACE)`
/// (one syscall, available on Linux and Android), then `hard_link` (portable,
/// but Android app sandboxes forbid it), then check-then-rename.
fn install_epoch_file(pki_dir: &Path, path: &Path, epoch: SystemTime) -> Result<EpochInstall> {
    use std::io::Write;
    let mut random = [0_u8; 8];
    getrandom::fill(&mut random).context("failed to obtain entropy for the allowlist epoch")?;
    let temporary = pki_dir.join(format!(".{ALLOWLIST_EPOCH_FILE}.{}", hex::encode(random)));
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let written = (|| -> Result<()> {
        let mut file = options.open(&temporary).with_context(|| {
            format!(
                "failed to create allowlist epoch temp `{}`",
                temporary.display()
            )
        })?;
        file.write_all(format!("{}\n", format_rfc3339_utc(epoch)?).as_bytes())?;
        file.sync_all()?;
        Ok(())
    })();
    let install = |temporary: &Path| -> Result<EpochInstall> {
        let context = || format!("failed to install allowlist epoch `{}`", path.display());
        match rename_noreplace(temporary, path) {
            Ok(Some(true)) => return Ok(EpochInstall::NoReplace),
            Ok(Some(false)) => return Ok(EpochInstall::Lost),
            Ok(None) => {}
            Err(error) => return Err(error).with_context(context),
        }
        match fs::hard_link(temporary, path) {
            Ok(()) => return Ok(EpochInstall::HardLink),
            Err(error) if error.kind() == ErrorKind::AlreadyExists => {
                return Ok(EpochInstall::Lost)
            }
            Err(_) => {}
        }
        if fs::symlink_metadata(path).is_ok() {
            return Ok(EpochInstall::Lost);
        }
        fs::rename(temporary, path).with_context(context)?;
        Ok(EpochInstall::Rename)
    };
    let installed = written.and_then(|()| install(&temporary));
    let _ = fs::remove_file(&temporary);
    installed
}

/// Create the epoch file when absent, or return the stored time.
///
/// An absent file with any `peers/*/trust.json` present is an error: the
/// epoch must never be re-created later than records that depend on it. An
/// empty or unparseable file is the same case when sidecars exist, and is
/// recreated when none do (a crash before the first record was written).
pub fn ensure_allowlist_epoch(pki_dir: &Path, peers_root: &Path) -> Result<SystemTime> {
    ensure_allowlist_epoch_inner(pki_dir, peers_root).map(|(epoch, _)| epoch)
}

fn ensure_allowlist_epoch_inner(
    pki_dir: &Path,
    peers_root: &Path,
) -> Result<(SystemTime, Option<EpochInstall>)> {
    let path = pki_dir.join(ALLOWLIST_EPOCH_FILE);
    let present = match fs::symlink_metadata(&path) {
        Ok(_) => true,
        Err(error) if error.kind() == ErrorKind::NotFound => false,
        Err(error) => {
            return Err(error)
                .with_context(|| format!("failed to inspect allowlist epoch `{}`", path.display()))
        }
    };
    if present {
        match read_epoch_file(&path) {
            Ok(epoch) => return Ok((epoch, None)),
            Err(error) => {
                if any_trust_sidecar(peers_root)? {
                    return Err(error);
                }
                eprintln!("o-node: recreating unusable allowlist epoch: {error:#}");
                // A concurrent starter may have removed it already.
                match fs::remove_file(&path) {
                    Ok(()) => {}
                    Err(error) if error.kind() == ErrorKind::NotFound => {}
                    Err(error) => {
                        return Err(error).with_context(|| {
                            format!(
                                "failed to remove unusable allowlist epoch `{}`",
                                path.display()
                            )
                        })
                    }
                }
            }
        }
    } else if any_trust_sidecar(peers_root)? {
        bail!(
            "allowlist epoch `{}` is missing but peer trust records exist under `{}`; \
             refusing to re-create the epoch after records were written",
            path.display(),
            peers_root.display()
        );
    }
    // Whole seconds, so the stored line and the returned time agree.
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system clock precedes the Unix epoch")?
        .as_secs();
    let how = install_epoch_file(pki_dir, &path, UNIX_EPOCH + Duration::from_secs(secs))?;
    // Read back so a concurrent winner's value is the one returned.
    Ok((read_epoch_file(&path)?, Some(how)))
}

/// The outcome of checking a presented client leaf.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LeafDecision {
    /// Held by an active peer record.
    Listed,
    /// The node's own LAN-open client leaf, when LAN-open is configured.
    LanOpen,
    /// Issued before the epoch and not yet expired.
    PreEpoch,
    Refused {
        leaf_sha256: String,
        /// `None` when the leaf does not parse.
        not_before: Option<SystemTime>,
    },
}

#[derive(Debug, Clone)]
pub struct LeafAllowlist {
    peers_root: PathBuf,
    epoch: SystemTime,
    leaves: HashSet<String>,
    lan_open_leaf: Option<String>,
}

impl LeafAllowlist {
    /// Collect `issued_leaf_sha256` from every active sidecar under
    /// `peers_root`. A sidecar that cannot be read is skipped with a warning:
    /// one bad file must never take serving down.
    pub fn load(
        peers_root: &Path,
        epoch: SystemTime,
        lan_open_leaf_sha256: Option<String>,
    ) -> Result<Self> {
        let mut leaves = HashSet::new();
        for directory in peer_directories(peers_root)? {
            let paths = StoredLanPeerPathsV1::for_directory(directory);
            match read_peer_trust(&paths) {
                Ok(Some(trust)) if trust.state == TrustState::Active => {
                    leaves.extend(
                        trust
                            .issued_leaf_sha256
                            .iter()
                            .map(|leaf| leaf.to_ascii_lowercase()),
                    );
                }
                Ok(_) => {}
                Err(error) => eprintln!(
                    "o-node: skipping unreadable peer trust `{}`: {error:#}",
                    paths.trust.display()
                ),
            }
        }
        Ok(Self {
            peers_root: peers_root.to_path_buf(),
            epoch,
            leaves,
            lan_open_leaf: lan_open_leaf_sha256.map(|leaf| leaf.to_ascii_lowercase()),
        })
    }

    pub fn epoch(&self) -> SystemTime {
        self.epoch
    }

    /// The peers directory this list was loaded from.
    pub fn peers_root(&self) -> &Path {
        &self.peers_root
    }

    /// Load again from the same peers directory, keeping the epoch and the
    /// LAN-open leaf. Used after a commit, on `SIGHUP`, and when a presented
    /// leaf misses (a pair made by a separate `o node pair` process).
    pub fn reload(&self) -> Result<Self> {
        Self::load(&self.peers_root, self.epoch, self.lan_open_leaf.clone())
    }

    pub fn decide(&self, leaf_der: &[u8], now: SystemTime) -> LeafDecision {
        let leaf_sha256 = hex::encode(Sha256::digest(leaf_der));
        if self.leaves.contains(&leaf_sha256) {
            return LeafDecision::Listed;
        }
        if self.lan_open_leaf.as_deref() == Some(leaf_sha256.as_str()) {
            return LeafDecision::LanOpen;
        }
        let validity =
            x509_parser::parse_x509_certificate(leaf_der)
                .ok()
                .map(|(_, certificate)| {
                    let validity = certificate.validity();
                    (
                        asn1_time_to_system_time(validity.not_before.timestamp()),
                        asn1_time_to_system_time(validity.not_after.timestamp()),
                    )
                });
        match validity {
            Some((not_before, not_after)) if not_before < self.epoch && now < not_after => {
                LeafDecision::PreEpoch
            }
            other => LeafDecision::Refused {
                leaf_sha256,
                not_before: other.map(|(not_before, _)| not_before),
            },
        }
    }
}

fn asn1_time_to_system_time(seconds: i64) -> SystemTime {
    if seconds >= 0 {
        UNIX_EPOCH + Duration::from_secs(seconds as u64)
    } else {
        UNIX_EPOCH - Duration::from_secs(seconds.unsigned_abs())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hosted_remote::{
        list_stored_lan_peers, load_stored_lan_peer, store_paired_lan_peer, write_peer_trust,
        PeerTrustV1, DEFAULT_LAN_NODE_PORT,
    };
    use std::path::PathBuf;
    use std::process::Command;

    fn openssl_available() -> bool {
        Command::new("openssl")
            .arg("version")
            .output()
            .is_ok_and(|output| output.status.success())
    }

    /// Generate a self-signed leaf; returns its DER. `days` negative is not
    /// supported by openssl, so expired leaves use `-not_after`.
    fn make_leaf(dir: &Path, name: &str, extra: &[&str]) -> Vec<u8> {
        let key = dir.join(format!("{name}.key"));
        let cert = dir.join(format!("{name}.pem"));
        let der = dir.join(format!("{name}.der"));
        let status = Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
            ])
            .args(["-nodes", "-subj", "/CN=test-leaf", "-keyout"])
            .arg(&key)
            .arg("-out")
            .arg(&cert)
            .args(extra)
            .output()
            .unwrap();
        assert!(
            status.status.success(),
            "{}",
            String::from_utf8_lossy(&status.stderr)
        );
        let status = Command::new("openssl")
            .args(["x509", "-in"])
            .arg(&cert)
            .args(["-outform", "DER", "-out"])
            .arg(&der)
            .status()
            .unwrap();
        assert!(status.success());
        fs::read(der).unwrap()
    }

    fn sha(der: &[u8]) -> String {
        hex::encode(Sha256::digest(der))
    }

    fn sidecar(root: &Path, node: &str, state: TrustState, leaves: &[String]) {
        fs::create_dir_all(root.join(node)).unwrap();
        let paths = StoredLanPeerPathsV1::for_root(root, node).unwrap();
        let mut trust: PeerTrustV1 = serde_json::from_value(serde_json::json!({
            "schema": "ostadix.lan-peer-trust/v1",
            "trust_source": "tailnet",
            "credentials": [{"type": "tailnet"}],
            "state": "active",
            "state_reason": null,
            "exchange_id": "e".repeat(64),
            "issued_leaf_sha256": [],
            "committed_at": "2026-01-01T00:00:00Z",
            "attested_at": "2026-01-01T00:00:00Z",
        }))
        .unwrap();
        trust.state = state;
        trust.issued_leaf_sha256 = leaves.to_vec();
        write_peer_trust(&paths, &trust).unwrap();
    }

    fn hour_ago() -> SystemTime {
        SystemTime::now() - Duration::from_secs(3_600)
    }

    #[test]
    fn rfc3339_round_trips_and_rejects_garbage() {
        let time = UNIX_EPOCH + Duration::from_secs(1_798_000_923);
        let text = format_rfc3339_utc(time).unwrap();
        assert_eq!(text, "2026-12-23T04:42:03Z");
        assert_eq!(parse_rfc3339_utc(&text).unwrap(), time);
        assert_eq!(
            parse_rfc3339_utc("2024-02-29T00:00:00Z").unwrap(),
            UNIX_EPOCH + Duration::from_secs(1_709_164_800)
        );
        for bad in [
            "",
            "2026-02-30T00:00:00Z",
            "2026-13-01T00:00:00Z",
            "2026-01-01 00:00:00Z",
            "2026-01-01T00:00:00+00:00",
        ] {
            assert!(parse_rfc3339_utc(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn epoch_created_when_no_sidecars() {
        let root = tempfile::tempdir().unwrap();
        let pki = root.path().join("pki");
        fs::create_dir(&pki).unwrap();
        let peers = root.path().join("peers-missing");
        let epoch = ensure_allowlist_epoch(&pki, &peers).unwrap();
        let text = fs::read_to_string(pki.join(ALLOWLIST_EPOCH_FILE)).unwrap();
        assert_eq!(text.lines().count(), 1);
        assert_eq!(parse_rfc3339_utc(text.trim()).unwrap(), epoch);
        // Stable on the second call.
        assert_eq!(ensure_allowlist_epoch(&pki, &peers).unwrap(), epoch);
    }

    #[test]
    fn epoch_missing_with_sidecar_is_error() {
        let root = tempfile::tempdir().unwrap();
        let pki = root.path().join("pki");
        fs::create_dir(&pki).unwrap();
        let peers = root.path().join("peers");
        sidecar(&peers, "ostadix-a", TrustState::Active, &[]);
        let error = ensure_allowlist_epoch(&pki, &peers).unwrap_err();
        assert!(
            format!("{error:#}").contains("allowlist epoch"),
            "{error:#}"
        );
        assert!(!pki.join(ALLOWLIST_EPOCH_FILE).exists());
    }

    #[test]
    fn peers_without_sidecars_do_not_block_epoch() {
        let root = tempfile::tempdir().unwrap();
        let pki = root.path().join("pki");
        fs::create_dir(&pki).unwrap();
        let peers = root.path().join("peers");
        fs::create_dir_all(peers.join("ostadix-old")).unwrap();
        ensure_allowlist_epoch(&pki, &peers).unwrap();
    }

    #[test]
    fn older_reader_ignores_sidecar() {
        // Store a peer through the plain path, then add the sidecar and the
        // epoch file. The existing readers (peer.json denies unknown fields)
        // must load the peer unchanged.
        let root = tempfile::tempdir().unwrap();
        let peers = root.path().join("peers");
        let store = || {
            store_paired_lan_peer(
                &peers,
                "192.0.2.8:7337".parse().unwrap(),
                "ostadix-test-node",
                "test-node.local",
                DEFAULT_LAN_NODE_PORT,
                true,
                "-----BEGIN CERTIFICATE-----\nremote-ca\n-----END CERTIFICATE-----\n",
                "-----BEGIN CERTIFICATE-----\nlocal-client\n-----END CERTIFICATE-----\n",
                b"-----BEGIN PRIVATE KEY-----\nkey\n-----END PRIVATE KEY-----\n",
                Some(&"a".repeat(64)),
            )
            .unwrap()
        };
        let (_, paths) = store();
        let before = load_stored_lan_peer(&peers, "ostadix-test-node").unwrap().0;
        sidecar(
            &peers,
            "ostadix-test-node",
            TrustState::Active,
            &["f".repeat(64)],
        );
        assert!(paths.trust.is_file());
        let pki = root.path().join("pki");
        fs::create_dir(&pki).unwrap();
        ensure_allowlist_epoch(&pki, &peers).unwrap_err(); // sidecar, no epoch
        fs::write(pki.join(ALLOWLIST_EPOCH_FILE), "2026-01-01T00:00:00Z\n").unwrap();
        assert_eq!(
            ensure_allowlist_epoch(&pki, &peers).unwrap(),
            parse_rfc3339_utc("2026-01-01T00:00:00Z").unwrap()
        );
        assert_eq!(
            fs::read_to_string(pki.join(ALLOWLIST_EPOCH_FILE))
                .unwrap()
                .lines()
                .count(),
            1
        );
        assert_eq!(
            load_stored_lan_peer(&peers, "ostadix-test-node").unwrap().0,
            before
        );
        let listed = list_stored_lan_peers(&peers).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].0, before);
        // A same-content re-store (the plain path) is still accepted.
        store();
    }

    #[test]
    fn empty_epoch_without_sidecars_is_recreated() {
        let root = tempfile::tempdir().unwrap();
        let pki = root.path().join("pki");
        fs::create_dir(&pki).unwrap();
        fs::write(pki.join(ALLOWLIST_EPOCH_FILE), "").unwrap();
        let epoch = ensure_allowlist_epoch(&pki, &root.path().join("peers")).unwrap();
        let text = fs::read_to_string(pki.join(ALLOWLIST_EPOCH_FILE)).unwrap();
        assert_eq!(parse_rfc3339_utc(text.trim()).unwrap(), epoch);
        // No temp files left behind.
        assert_eq!(fs::read_dir(&pki).unwrap().count(), 1);
    }

    #[test]
    fn empty_epoch_with_sidecar_is_error() {
        let root = tempfile::tempdir().unwrap();
        let pki = root.path().join("pki");
        fs::create_dir(&pki).unwrap();
        fs::write(pki.join(ALLOWLIST_EPOCH_FILE), "").unwrap();
        let peers = root.path().join("peers");
        sidecar(&peers, "ostadix-a", TrustState::Active, &[]);
        let error = ensure_allowlist_epoch(&pki, &peers).unwrap_err();
        assert!(
            format!("{error:#}").contains("allowlist epoch"),
            "{error:#}"
        );
        assert_eq!(fs::read(pki.join(ALLOWLIST_EPOCH_FILE)).unwrap(), b"");
    }

    #[test]
    fn concurrent_ensure_agrees() {
        let root = tempfile::tempdir().unwrap();
        let pki = root.path().join("pki");
        fs::create_dir(&pki).unwrap();
        let peers = root.path().join("peers");
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(4));
        let handles: Vec<_> = (0..4)
            .map(|_| {
                let (pki, peers, barrier) = (pki.clone(), peers.clone(), barrier.clone());
                std::thread::spawn(move || {
                    barrier.wait();
                    ensure_allowlist_epoch_inner(&pki, &peers).unwrap()
                })
            })
            .collect();
        let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        let path = pki.join(ALLOWLIST_EPOCH_FILE);
        let text = fs::read_to_string(&path).unwrap();
        assert_eq!(text.lines().count(), 1);
        let fin = parse_rfc3339_utc(text.trim()).unwrap();
        assert_eq!(fs::read_dir(&pki).unwrap().count(), 1);
        let installs: Vec<_> = results.iter().filter_map(|r| r.1).collect();
        eprintln!("epoch install paths: {installs:?}");
        let atomic = installs
            .iter()
            .all(|how| !matches!(how, EpochInstall::Rename));
        for (epoch, _) in &results {
            if atomic {
                assert_eq!(*epoch, fin);
            } else {
                let gap = epoch
                    .duration_since(fin)
                    .or_else(|_| fin.duration_since(*epoch))
                    .unwrap();
                assert!(gap <= Duration::from_secs(1), "{gap:?}");
            }
        }
    }

    #[test]
    fn install_probe_reports_path() {
        // Records which install path this platform takes.
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join(ALLOWLIST_EPOCH_FILE);
        let how = install_epoch_file(root.path(), &path, SystemTime::now()).unwrap();
        eprintln!("install path on this platform: {how:?}");
        assert_ne!(how, EpochInstall::Lost);
        // A second install never replaces the first.
        let before = fs::read(&path).unwrap();
        let again = install_epoch_file(
            root.path(),
            &path,
            SystemTime::now() + Duration::from_secs(5),
        )
        .unwrap();
        assert!(matches!(again, EpochInstall::Lost | EpochInstall::Rename));
        if how != EpochInstall::Rename {
            assert_eq!(again, EpochInstall::Lost);
            assert_eq!(fs::read(&path).unwrap(), before);
        }
    }

    #[test]
    fn listed_leaf_admitted() {
        if !openssl_available() {
            eprintln!("skipping: openssl not available");
            return;
        }
        let root = tempfile::tempdir().unwrap();
        let der = make_leaf(root.path(), "a", &["-days", "2"]);
        let peers = root.path().join("peers");
        sidecar(&peers, "ostadix-a", TrustState::Active, &[sha(&der)]);
        let list = LeafAllowlist::load(&peers, hour_ago(), None).unwrap();
        assert_eq!(list.decide(&der, SystemTime::now()), LeafDecision::Listed);
    }

    #[test]
    fn lan_open_leaf_only_when_configured() {
        if !openssl_available() {
            eprintln!("skipping: openssl not available");
            return;
        }
        let root = tempfile::tempdir().unwrap();
        let der = make_leaf(root.path(), "a", &["-days", "2"]);
        let peers = root.path().join("peers");
        let configured = LeafAllowlist::load(&peers, hour_ago(), Some(sha(&der))).unwrap();
        assert_eq!(
            configured.decide(&der, SystemTime::now()),
            LeafDecision::LanOpen
        );
        let unconfigured = LeafAllowlist::load(&peers, hour_ago(), None).unwrap();
        assert!(matches!(
            unconfigured.decide(&der, SystemTime::now()),
            LeafDecision::Refused { .. }
        ));
    }

    #[test]
    fn pre_epoch_leaf_admitted_until_expiry() {
        if !openssl_available() {
            eprintln!("skipping: openssl not available");
            return;
        }
        let root = tempfile::tempdir().unwrap();
        let der = make_leaf(root.path(), "a", &["-days", "2"]);
        let peers = root.path().join("peers");
        // Epoch one day after the leaf was issued.
        let epoch = SystemTime::now() + Duration::from_secs(86_400);
        let list = LeafAllowlist::load(&peers, epoch, None).unwrap();
        assert_eq!(list.decide(&der, SystemTime::now()), LeafDecision::PreEpoch);
        // Past notAfter (2 days + margin) it is refused, with notBefore known.
        let later = SystemTime::now() + Duration::from_secs(3 * 86_400);
        match list.decide(&der, later) {
            LeafDecision::Refused {
                leaf_sha256,
                not_before,
            } => {
                assert_eq!(leaf_sha256, sha(&der));
                assert!(not_before.is_some());
            }
            other => panic!("expected Refused, got {other:?}"),
        }
    }

    #[test]
    fn post_epoch_unlisted_leaf_refused() {
        if !openssl_available() {
            eprintln!("skipping: openssl not available");
            return;
        }
        let root = tempfile::tempdir().unwrap();
        let der = make_leaf(root.path(), "a", &["-days", "2"]);
        let peers = root.path().join("peers");
        let list = LeafAllowlist::load(&peers, hour_ago(), None).unwrap();
        assert!(matches!(
            list.decide(&der, SystemTime::now()),
            LeafDecision::Refused {
                not_before: Some(_),
                ..
            }
        ));
    }

    #[test]
    fn unparseable_leaf_refused_without_not_before() {
        let root = tempfile::tempdir().unwrap();
        let list = LeafAllowlist::load(&root.path().join("peers"), hour_ago(), None).unwrap();
        match list.decide(b"not a certificate", SystemTime::now()) {
            LeafDecision::Refused {
                not_before,
                leaf_sha256,
            } => {
                assert!(not_before.is_none());
                assert_eq!(leaf_sha256, sha(b"not a certificate"));
            }
            other => panic!("expected Refused, got {other:?}"),
        }
    }

    #[test]
    fn suspended_record_leaf_refused() {
        if !openssl_available() {
            eprintln!("skipping: openssl not available");
            return;
        }
        let root = tempfile::tempdir().unwrap();
        let der = make_leaf(root.path(), "a", &["-days", "2"]);
        let peers = root.path().join("peers");
        sidecar(&peers, "ostadix-a", TrustState::Suspended, &[sha(&der)]);
        let list = LeafAllowlist::load(&peers, hour_ago(), None).unwrap();
        assert!(matches!(
            list.decide(&der, SystemTime::now()),
            LeafDecision::Refused { .. }
        ));
    }

    #[test]
    fn bad_sidecar_is_skipped_not_fatal() {
        if !openssl_available() {
            eprintln!("skipping: openssl not available");
            return;
        }
        let root = tempfile::tempdir().unwrap();
        let der = make_leaf(root.path(), "a", &["-days", "2"]);
        let peers = root.path().join("peers");
        sidecar(&peers, "ostadix-good", TrustState::Active, &[sha(&der)]);
        let bad: PathBuf = peers.join("ostadix-bad");
        fs::create_dir_all(&bad).unwrap();
        fs::write(bad.join("trust.json"), b"{ not json").unwrap();
        let list = LeafAllowlist::load(&peers, hour_ago(), None).unwrap();
        assert_eq!(list.decide(&der, SystemTime::now()), LeafDecision::Listed);
    }
}
