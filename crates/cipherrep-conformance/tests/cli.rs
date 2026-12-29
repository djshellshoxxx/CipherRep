//! Process behaviour of the `cipherrep-conformance` binary. Noncryptographic test data.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_cipherrep-conformance"))
}

fn fixtures_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures")
}

/// A fixtures directory holding one file that is a finding.
struct FindingDir(PathBuf);

impl FindingDir {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "cipherrep-conformance-{}-{name}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("broken.json"), "{").unwrap();
        Self(dir)
    }
}

impl Drop for FindingDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// A pipe whose reader is already gone, so the first write fails.
fn closed_pipe() -> std::io::PipeWriter {
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    writer
}

#[test]
fn closed_pipe_keeps_the_exit_code_of_the_verdict() {
    let findings = FindingDir::new("pipe");
    for json in [&[][..], &["--json"]] {
        for (dir, code) in [(fixtures_root(), 0), (findings.0.clone(), 1)] {
            let out = bin()
                .arg("--fixtures")
                .arg(&dir)
                .args(json)
                .stdout(closed_pipe())
                .output()
                .unwrap();
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert_eq!(out.status.code(), Some(code), "{json:?}: {stderr}");
            assert!(!stderr.contains("panicked"), "{stderr}");

            let status = bin()
                .arg("--fixtures")
                .arg(&dir)
                .args(json)
                .stdout(closed_pipe())
                .stderr(closed_pipe())
                .status()
                .unwrap();
            assert_eq!(status.code(), Some(code), "{json:?}");
        }
    }
}

#[cfg(target_os = "linux")]
#[test]
fn unwritable_stdout_is_an_error() {
    let full = || {
        fs::OpenOptions::new()
            .write(true)
            .open("/dev/full")
            .unwrap()
    };
    for json in [&[][..], &["--json"]] {
        let out = bin()
            .arg("--fixtures")
            .arg(fixtures_root())
            .args(json)
            .stdout(full())
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{json:?}: {stderr}");
        assert!(stderr.contains("error: unable to write output"), "{stderr}");
    }
    let status = bin().arg("--bogus").stderr(full()).status().unwrap();
    assert_eq!(status.code(), Some(2));
}

#[cfg(unix)]
#[test]
fn arguments_that_are_not_utf8() {
    use std::ffi::{OsStr, OsString};
    use std::os::unix::ffi::{OsStrExt, OsStringExt};

    let bad = OsStr::from_bytes(b"\xff");
    for args in [&[bad][..], &["--profiles".as_ref(), bad]] {
        let out = bin().args(args).output().unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{args:?}: {stderr}");
        assert!(stderr.starts_with("usage:"), "{stderr}");
    }

    let findings = FindingDir::new("name");
    let mut name = findings.0.as_os_str().to_owned().into_vec();
    name.extend_from_slice(b"/\xff");
    let dir = PathBuf::from(OsString::from_vec(name));
    fs::create_dir(&dir).unwrap();
    fs::write(dir.join("broken.json"), "{").unwrap();
    let out = bin().arg("--fixtures").arg(&dir).output().unwrap();
    assert_eq!(out.status.code(), Some(1));
}

#[test]
fn provenance_fails_closed_when_spec_dir_unavailable() {
    let base = std::env::temp_dir().join(format!(
        "cipherrep-conformance-{}-nospec",
        std::process::id()
    ));
    let work = base.join("a/b/c/d");
    let fixtures = work.join("fixtures");
    fs::create_dir_all(&fixtures).unwrap();
    fs::write(
        fixtures.join("bad-ref.json"),
        r#"{"fixture_version":"0.2","spec_ref":"spec/does-not-exist.md:1-999999","fixture_id":"bad-ref","profile":"R0-arithmetic","kind":"arithmetic-mock","input":{"ratings":[90,90],"threshold":90,"minimum_count":2},"expected":{"status":"VALID"}}"#,
    )
    .unwrap();
    let out = bin()
        .current_dir(&work)
        .arg("--fixtures")
        .arg(&fixtures)
        .output()
        .unwrap();
    let _ = fs::remove_dir_all(&base);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(1),
        "stdout={stdout}\nstderr={stderr}"
    );
    assert!(
        stdout.contains("spec directory not found"),
        "stdout={stdout}\nstderr={stderr}"
    );
}
