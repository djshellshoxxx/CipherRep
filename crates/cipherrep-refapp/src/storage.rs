//! Crash-safe atomic file persistence for explicit `--out <FILE>` exports (MOD-13).
//!
//! No ambient persistence occurs anywhere in `cipherrep-refapp`; writes happen only when the caller
//! supplies an explicit `--out` path. Atomic writes create a unique sibling temporary file via
//! `OpenOptions::create_new(true)` (preventing symlink clobber and race conditions), flush data
//! with `File::sync_all()`, close the file handle, and atomically rename into place. Any failure
//! removes the sibling temporary file and leaves any pre-existing target file intact.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::envelope::RefAppError;

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

const TEMP_RETRY_CAP: usize = 1024;

/// Write `bytes` to `target_path` atomically via a unique sibling temporary file, `sync_all`,
/// `rename`, and best-effort Unix parent-directory `sync_all`.
///
/// # Errors
/// Returns [`RefAppError::Io`] if `target_path` is empty, points to an existing directory, lacks an
/// existing parent directory, or if creating, writing, syncing, or renaming the temporary sibling
/// file fails. On any error after temporary file creation, the temporary file is removed and any
/// pre-existing `target_path` remains untouched.
pub fn write_atomic_file(target_path: &Path, bytes: &[u8]) -> Result<(), RefAppError> {
    write_atomic_with_hook(target_path, bytes, |_| Ok(()))
}

/// Read at most `max_bytes` from a regular file at `path`, failing closed before loading oversized
/// inputs or non-regular files (such as FIFOs or device nodes) into memory.
///
/// # Errors
/// - [`RefAppError::Io`] if `path` cannot be opened, inspected, or read.
/// - [`RefAppError::InvalidInput`] if `path` is not a regular file or exceeds `max_bytes` bytes.
pub fn read_bounded_bytes(
    path: &Path,
    max_bytes: usize,
    label: &str,
) -> Result<Vec<u8>, RefAppError> {
    let file = File::open(path).map_err(|_| RefAppError::Io(format!("unable to read {label}")))?;
    let meta = file
        .metadata()
        .map_err(|_| RefAppError::Io(format!("unable to inspect metadata for {label}")))?;
    if !meta.file_type().is_file() {
        return Err(RefAppError::InvalidInput(format!(
            "{label} must be a regular file"
        )));
    }
    let max_u64 = u64::try_from(max_bytes).unwrap_or(u64::MAX);
    if meta.len() > max_u64 {
        return Err(RefAppError::InvalidInput(format!(
            "{label} exceeds maximum allowed input size ({max_bytes} bytes)"
        )));
    }
    let limit = max_u64.saturating_add(1);
    let mut buf = Vec::new();
    file.take(limit)
        .read_to_end(&mut buf)
        .map_err(|_| RefAppError::Io(format!("unable to read {label}")))?;
    if buf.len() > max_bytes {
        return Err(RefAppError::InvalidInput(format!(
            "{label} exceeds maximum allowed input size ({max_bytes} bytes)"
        )));
    }
    Ok(buf)
}

/// Read at most `max_bytes` of valid UTF-8 text from a regular file at `path`.
///
/// # Errors
/// - [`RefAppError::Io`] if `path` cannot be opened, inspected, or read.
/// - [`RefAppError::InvalidInput`] if `path` is not a regular file, exceeds `max_bytes`, or
///   contains invalid UTF-8 bytes.
pub fn read_bounded_utf8(
    path: &Path,
    max_bytes: usize,
    label: &str,
) -> Result<String, RefAppError> {
    let raw = read_bounded_bytes(path, max_bytes, label)?;
    String::from_utf8(raw)
        .map_err(|_| RefAppError::InvalidInput(format!("{label} must be valid UTF-8")))
}

fn write_atomic_with_hook<F>(
    target_path: &Path,
    bytes: &[u8],
    after_sync_hook: F,
) -> Result<(), RefAppError>
where
    F: FnOnce(&Path) -> io::Result<()>,
{
    if target_path.as_os_str().is_empty() {
        return Err(RefAppError::Io(
            "explicit --out path must not be empty".to_owned(),
        ));
    }
    let raw_lossy = target_path.to_string_lossy();
    if raw_lossy.ends_with('/') || raw_lossy.ends_with('\\') {
        return Err(RefAppError::Io(
            "explicit --out path must name a file, not a directory".to_owned(),
        ));
    }
    if target_path.file_name().is_none() {
        return Err(RefAppError::Io(
            "explicit --out path must name a target file".to_owned(),
        ));
    }
    if target_path.is_dir() {
        return Err(RefAppError::Io(
            "explicit --out path points to an existing directory".to_owned(),
        ));
    }

    let parent = match target_path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    if !parent.is_dir() {
        return Err(RefAppError::Io(
            "parent directory for explicit --out path does not exist or is not a directory"
                .to_owned(),
        ));
    }

    let (tmp_path, mut file) = create_unique_sibling_temp(parent)?;
    let write_res = (|| -> io::Result<()> {
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        after_sync_hook(&tmp_path)?;
        fs::rename(&tmp_path, target_path)?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
        return Err(RefAppError::Io(
            "unable to write output atomically to explicit --out path".to_owned(),
        ));
    }

    sync_parent_dir(parent);
    Ok(())
}

#[cfg(unix)]
fn sync_parent_dir(parent: &Path) {
    // Best-effort directory entry durability after atomic rename on POSIX filesystems.
    // Some virtual/network filesystems do not support fsync on directory descriptors.
    if let Ok(dir) = File::open(parent) {
        let _ = dir.sync_all();
    }
}

#[cfg(not(unix))]
fn sync_parent_dir(_parent: &Path) {}

fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

fn temp_entropy_seed(parent: &Path, pid: u32, seq: u64) -> u64 {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0_u128, |d| d.as_nanos());
    let time_lo = nanos as u64;
    let time_hi = (nanos >> 64) as u64;
    let stack_marker = 0_u8;
    let stack_addr = std::ptr::from_ref(&stack_marker) as usize as u64;
    let parent_addr = std::ptr::from_ref(parent).cast::<u8>() as usize as u64;
    let mut state = splitmix64(time_lo ^ (u64::from(pid) << 32) ^ seq);
    state = splitmix64(state ^ time_hi ^ stack_addr);
    splitmix64(state ^ parent_addr)
}

fn create_unique_sibling_temp(parent: &Path) -> Result<(PathBuf, File), RefAppError> {
    let pid = std::process::id();
    let base_seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut state = temp_entropy_seed(parent, pid, base_seq);
    for attempt in 0..TEMP_RETRY_CAP {
        let seq = if attempt == 0 {
            base_seq
        } else {
            TMP_COUNTER.fetch_add(1, Ordering::Relaxed)
        };
        state = splitmix64(state ^ seq);
        let suffix_a = state;
        state = splitmix64(state.wrapping_add(1));
        let suffix_b = state;
        let tmp_path = parent.join(format!(
            ".cipherrep-refapp-{pid}-{suffix_a:016x}{suffix_b:016x}.tmp"
        ));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
        {
            Ok(file) => return Ok((tmp_path, file)),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(_) => {
                return Err(RefAppError::Io(
                    "unable to create temporary sibling file for atomic --out write".to_owned(),
                ));
            }
        }
    }
    Err(RefAppError::Io(
        "unable to allocate unique temporary sibling file for atomic --out write".to_owned(),
    ))
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]
mod tests {
    use super::*;

    static TEST_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempDirGuard(PathBuf);

    impl TempDirGuard {
        fn new(label: &str) -> Self {
            let seq = TEST_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
            let pid = std::process::id();
            let dir =
                std::env::temp_dir().join(format!("cipherrep-refapp-storage-{pid}-{seq}-{label}"));
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn count_tmp_siblings(dir: &Path) -> usize {
        fs::read_dir(dir)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| {
                entry
                    .file_name()
                    .to_str()
                    .is_some_and(|name| name.ends_with(".tmp"))
            })
            .count()
    }

    #[test]
    fn atomic_write_succeeds_and_leaves_zero_tmp_siblings() {
        let dir = TempDirGuard::new("fresh");
        let target = dir.path().join("bundle.json");

        write_atomic_file(&target, b"{\"schema\":\"refapp-mock-v0\"}\n").unwrap();

        assert_eq!(
            fs::read(&target).unwrap(),
            b"{\"schema\":\"refapp-mock-v0\"}\n"
        );
        assert_eq!(count_tmp_siblings(dir.path()), 0);
    }

    #[test]
    fn atomic_write_overwrites_existing_valid_file_cleanly() {
        let dir = TempDirGuard::new("overwrite");
        let target = dir.path().join("state.json");
        fs::write(&target, b"old-content-v1").unwrap();

        write_atomic_file(&target, b"new-content-v2").unwrap();

        assert_eq!(fs::read(&target).unwrap(), b"new-content-v2");
        assert_eq!(count_tmp_siblings(dir.path()), 0);
    }

    #[test]
    fn failing_write_preserves_existing_file_and_leaves_zero_tmp_files() {
        let dir = TempDirGuard::new("fail");
        let target = dir.path().join("existing.json");
        fs::write(&target, b"intact-previous-state").unwrap();

        // Missing parent directory fails closed without creating partial files.
        let missing_parent = dir.path().join("missing_subdir").join("out.json");
        assert!(write_atomic_file(&missing_parent, b"partial").is_err());
        assert!(!missing_parent.exists());

        // Existing directory target fails closed without creating partial files.
        let subdir = dir.path().join("subdir");
        fs::create_dir(&subdir).unwrap();
        assert!(write_atomic_file(&subdir, b"partial").is_err());
        assert!(subdir.is_dir());
        assert_eq!(count_tmp_siblings(dir.path()), 0);

        // Simulated post-sync/pre-rename I/O failure cleans up sibling temp file and keeps target intact.
        let err = write_atomic_with_hook(&target, b"corrupted-replacement", |tmp_path| {
            assert!(tmp_path.exists());
            Err(io::Error::other("simulated crash before rename"))
        })
        .unwrap_err();
        assert!(matches!(err, RefAppError::Io(_)));
        assert_eq!(fs::read(&target).unwrap(), b"intact-previous-state");
        assert_eq!(count_tmp_siblings(dir.path()), 0);
    }

    #[test]
    fn atomic_write_resists_predictable_temp_name_collision_dos_w4_aud_013() {
        let dir = TempDirGuard::new("collision-dos");
        let pid = std::process::id();
        // Pre-create all 64 predictable sequential temp names that the old implementation probed.
        let current_seq = TMP_COUNTER.load(Ordering::Relaxed);
        for offset in 0..128_u64 {
            let decoy = dir.path().join(format!(
                ".cipherrep-refapp-{pid}-{}.tmp",
                current_seq + offset
            ));
            fs::write(&decoy, b"attacker-decoy").unwrap();
        }

        let target = dir.path().join("bundle.json");
        write_atomic_file(&target, b"{\"schema\":\"refapp-mock-v0\"}\n").unwrap();
        assert_eq!(
            fs::read(&target).unwrap(),
            b"{\"schema\":\"refapp-mock-v0\"}\n"
        );
    }

    #[test]
    fn bounded_reader_enforces_exact_limit_utf8_and_regular_file_check() {
        let dir = TempDirGuard::new("bounded-read");
        let ok_file = dir.path().join("exact.txt");
        fs::write(&ok_file, b"abcd").unwrap();
        assert_eq!(read_bounded_utf8(&ok_file, 4, "test file").unwrap(), "abcd");

        let over_err = read_bounded_utf8(&ok_file, 3, "test file").unwrap_err();
        assert!(matches!(over_err, RefAppError::InvalidInput(_)));

        let dir_err = read_bounded_bytes(dir.path(), 1024, "test dir").unwrap_err();
        assert!(matches!(dir_err, RefAppError::InvalidInput(_)));

        let bad_utf8 = dir.path().join("bad.bin");
        fs::write(&bad_utf8, [0xff_u8, 0xfe]).unwrap();
        let utf8_err = read_bounded_utf8(&bad_utf8, 16, "bad utf8").unwrap_err();
        assert!(matches!(utf8_err, RefAppError::InvalidInput(_)));
    }
}
