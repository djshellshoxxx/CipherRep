//! Crash-safe atomic file persistence for explicit `--out <FILE>` exports (MOD-13).
//!
//! No ambient persistence occurs anywhere in `cipherrep-refapp`; writes happen only when the caller
//! supplies an explicit `--out` path. Atomic writes create a unique sibling temporary file via
//! `OpenOptions::create_new(true)` (preventing symlink clobber and race conditions), flush data
//! with `File::sync_all()`, close the file handle, and atomically rename into place. Any failure
//! removes the sibling temporary file and leaves any pre-existing target file intact.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::envelope::RefAppError;

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Write `bytes` to `target_path` atomically via a unique sibling temporary file, `sync_all`, and
/// `rename`.
///
/// # Errors
/// Returns [`RefAppError::Io`] if `target_path` is empty, points to an existing directory, lacks an
/// existing parent directory, or if creating, writing, syncing, or renaming the temporary sibling
/// file fails. On any error after temporary file creation, the temporary file is removed and any
/// pre-existing `target_path` remains untouched.
pub fn write_atomic_file(target_path: &Path, bytes: &[u8]) -> Result<(), RefAppError> {
    write_atomic_with_hook(target_path, bytes, |_| Ok(()))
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

    Ok(())
}

fn create_unique_sibling_temp(parent: &Path) -> Result<(PathBuf, fs::File), RefAppError> {
    let pid = std::process::id();
    for _ in 0..64 {
        let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp_path = parent.join(format!(".cipherrep-refapp-{pid}-{seq}.tmp"));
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
}
