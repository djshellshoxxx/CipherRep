//! Crash-safe atomic file persistence for explicit `--out <FILE>` exports (MOD-13).
//!
//! No ambient persistence occurs anywhere in `cipherrep-refapp`; writes happen only when the caller
//! supplies an explicit `--out` path. Atomic writes create a unique sibling temporary file via
//! `OpenOptions::create_new(true)` (preventing symlink clobber and race conditions), flush data
//! with `File::sync_all()`, close the file handle, and atomically rename into place. Any failure
//! removes the sibling temporary file and leaves any pre-existing target file intact.
//!
//! An existing target must be a regular file: renaming over a symlink, FIFO or device node would
//! replace the entry itself instead of writing through it. On Unix the replacement keeps the
//! existing file's read, write and execute bits; ownership and extended attributes are not copied.

use std::fs::{self, File, Metadata, OpenOptions};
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
/// Returns [`RefAppError::Io`] if `target_path` is empty, names an existing directory, symlink or
/// other non-regular file, lacks an existing parent directory, or if creating, writing, syncing,
/// setting permissions on, or renaming the temporary sibling file fails. On any error after temporary file creation, the temporary file is removed and any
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
    // Checked before opening because opening a FIFO with no writer blocks.
    let path_meta =
        fs::metadata(path).map_err(|_| RefAppError::Io(format!("unable to read {label}")))?;
    require_regular_input(&path_meta, label)?;
    let file = File::open(path).map_err(|_| RefAppError::Io(format!("unable to read {label}")))?;
    let meta = file
        .metadata()
        .map_err(|_| RefAppError::Io(format!("unable to inspect metadata for {label}")))?;
    // Checked again on the handle in case the path changed between the two calls.
    require_regular_input(&meta, label)?;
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

fn require_regular_input(meta: &Metadata, label: &str) -> Result<(), RefAppError> {
    if meta.file_type().is_file() {
        return Ok(());
    }
    Err(RefAppError::InvalidInput(format!(
        "{label} must be a regular file"
    )))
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
    let existing = inspect_out_target(target_path)?;

    let (tmp_path, mut file) = create_unique_sibling_temp(parent, existing.as_ref())?;
    let write_res = (|| -> io::Result<()> {
        if let Some(meta) = &existing {
            keep_permissions(&file, meta)?;
        }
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

/// Metadata of an existing regular target, or `None` when nothing exists at `target_path`.
fn inspect_out_target(target_path: &Path) -> Result<Option<Metadata>, RefAppError> {
    let refusal = match fs::symlink_metadata(target_path) {
        Ok(meta) if meta.file_type().is_file() => return Ok(Some(meta)),
        Ok(meta) if meta.file_type().is_symlink() => {
            "explicit --out path is a symbolic link; name the target file directly"
        }
        Ok(meta) if meta.is_dir() => "explicit --out path points to an existing directory",
        Ok(_) => "explicit --out path exists and is not a regular file",
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(_) => "unable to inspect explicit --out path",
    };
    Err(RefAppError::Io(refusal.to_owned()))
}

/// Give the temporary file the mode of the file it will replace, before any content is written.
#[cfg(unix)]
fn keep_permissions(file: &File, existing: &Metadata) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mode = existing.permissions().mode() & 0o777;
    file.set_permissions(fs::Permissions::from_mode(mode))
}

#[cfg(not(unix))]
fn keep_permissions(_file: &File, _existing: &Metadata) -> io::Result<()> {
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

/// Options for the temporary sibling. When it replaces an existing file it starts owner-only, so
/// it is never readable by anyone the final mode excludes; a new file gets the umask default.
fn temp_open_options(existing: Option<&Metadata>) -> OpenOptions {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    if existing.is_some() {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    #[cfg(not(unix))]
    let _ = existing;
    options
}

fn create_unique_sibling_temp(
    parent: &Path,
    existing: Option<&Metadata>,
) -> Result<(PathBuf, File), RefAppError> {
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
        match temp_open_options(existing).open(&tmp_path) {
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

    #[cfg(unix)]
    fn make_fifo(path: &Path) {
        let status = std::process::Command::new("mkfifo")
            .arg(path)
            .status()
            .unwrap();
        assert!(status.success());
    }

    #[cfg(unix)]
    #[test]
    fn atomic_write_keeps_existing_file_mode() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDirGuard::new("mode");
        let target = dir.path().join("out.json");
        fs::write(&target, b"old").unwrap();

        // 0o600 narrows and 0o664 widens what a umask of 022 would give a new file.
        for mode in [0o600, 0o664] {
            fs::set_permissions(&target, fs::Permissions::from_mode(mode)).unwrap();
            write_atomic_file(&target, b"new").unwrap();
            let after = fs::metadata(&target).unwrap().permissions().mode();
            assert_eq!(after & 0o777, mode);
        }
        assert_eq!(fs::read(&target).unwrap(), b"new");
    }

    #[cfg(unix)]
    #[test]
    fn temp_sibling_is_owner_only_before_the_final_mode_is_applied() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDirGuard::new("temp-mode");
        let target = dir.path().join("out.json");
        fs::write(&target, b"old").unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o664)).unwrap();
        let mode_of = |file: &File| file.metadata().unwrap().permissions().mode() & 0o777;

        let existing = fs::metadata(&target).unwrap();
        let (_, replacing) = create_unique_sibling_temp(dir.path(), Some(&existing)).unwrap();
        assert_eq!(mode_of(&replacing) & 0o077, 0);

        // A new target keeps whatever the umask gives an ordinary file.
        let ordinary = File::create(dir.path().join("ordinary")).unwrap();
        let (_, fresh) = create_unique_sibling_temp(dir.path(), None).unwrap();
        assert_eq!(mode_of(&fresh), mode_of(&ordinary));
    }

    #[cfg(unix)]
    #[test]
    fn atomic_write_refuses_symlink_and_non_regular_targets() {
        use std::os::unix::fs::{FileTypeExt, symlink};
        let dir = TempDirGuard::new("non-regular");
        let referent = dir.path().join("real.json");
        fs::write(&referent, b"referent").unwrap();
        let link = dir.path().join("link.json");
        symlink(&referent, &link).unwrap();
        let dangling = dir.path().join("dangling.json");
        symlink(dir.path().join("absent"), &dangling).unwrap();
        let fifo = dir.path().join("pipe.json");
        make_fifo(&fifo);

        for (target, wording) in [
            (&link, "symbolic link"),
            (&dangling, "symbolic link"),
            (&fifo, "not a regular file"),
        ] {
            let err = write_atomic_file(target, b"replacement").unwrap_err();
            assert!(
                matches!(&err, RefAppError::Io(msg) if msg.contains(wording)),
                "{err}"
            );
        }

        assert!(
            fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(fs::read(&referent).unwrap(), b"referent");
        assert!(fs::symlink_metadata(&fifo).unwrap().file_type().is_fifo());
        assert!(!dir.path().join("absent").exists());
        assert_eq!(count_tmp_siblings(dir.path()), 0);
    }

    #[cfg(unix)]
    #[test]
    fn bounded_reader_rejects_fifo_without_blocking() {
        let dir = TempDirGuard::new("read-fifo");
        let fifo = dir.path().join("in.json");
        make_fifo(&fifo);

        // A regression blocks in open, so wait on a channel instead of hanging the test run.
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || tx.send(read_bounded_bytes(&fifo, 16, "test fifo")));
        let res = rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("read_bounded_bytes blocked on a FIFO");
        assert!(matches!(res, Err(RefAppError::InvalidInput(_))));
    }
}
