//! Runs the line tool.

use std::io::Write;
use std::process::{Command, Output, Stdio};

/// The four flags for limits in the order of the profile.
pub fn flags(limits: [usize; 4]) -> Vec<String> {
    [
        "--max-input-len",
        "--max-depth",
        "--max-items",
        "--max-string-len",
    ]
    .iter()
    .zip(limits)
    .flat_map(|(flag, limit)| [(*flag).to_owned(), limit.to_string()])
    .collect()
}

pub fn run_tool<S: AsRef<std::ffi::OsStr>>(args: &[S], input: &[u8]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_dcbor_tool"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    std::thread::scope(|scope| {
        // Written while the output is read. The tool may stop early, so a broken pipe is fine.
        scope.spawn(move || {
            let _ = stdin.write_all(input);
        });
        child.wait_with_output().unwrap()
    })
}
