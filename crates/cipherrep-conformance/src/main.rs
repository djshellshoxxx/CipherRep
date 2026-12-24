//! CLI for the Rust conformance runner. Noncryptographic mock profiles only.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::fmt::Write as _;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use cipherrep_conformance::runner::{RunOptions, run};

const USAGE: &str = "usage: cipherrep-conformance [--fixtures DIR] [--profiles P1,P2] [--json]";

/// Stderr is the last place to report to; if it fails, the exit code still tells the result.
fn report_error(line: &str) {
    let _ = writeln!(io::stderr(), "{line}");
}

fn usage_error() -> ExitCode {
    report_error(USAGE);
    ExitCode::from(2)
}

fn main() -> ExitCode {
    let mut dir = PathBuf::from("tests/fixtures");
    let mut opts = RunOptions::default();
    let mut json = false;
    let mut args = std::env::args_os().skip(1);
    while let Some(arg) = args.next() {
        // A lossy name never equals a flag, so non-UTF-8 text is a usage error.
        match arg.to_string_lossy().as_ref() {
            "--fixtures" => match args.next() {
                Some(v) => dir = PathBuf::from(v),
                None => return usage_error(),
            },
            "--profiles" => match args.next().and_then(|v| v.into_string().ok()) {
                Some(v) => {
                    opts.profiles = Some(
                        v.split(',')
                            .filter(|s| !s.is_empty())
                            .map(str::to_owned)
                            .collect(),
                    );
                }
                None => return usage_error(),
            },
            "--json" => json = true,
            _ => return usage_error(),
        }
    }

    let report = match run(&dir, &opts) {
        Ok(r) => r,
        Err(e) => {
            report_error(&format!("error: {e}"));
            return ExitCode::from(2);
        }
    };

    let findings = report.findings();
    let summary = format!(
        "rust: checked {} fixture(s); {} finding(s)",
        report.checked(),
        findings.len()
    );
    let mut out = String::new();
    if json {
        for r in report.results() {
            let obj = match &r.verdict {
                Some(v) => serde_json::json!({
                    "fixture_id": r.fixture_id,
                    "status": v.status.as_str(),
                    "reason": v.reason.map(|x| x.as_str()),
                    "final_state": v.final_state,
                }),
                None => serde_json::json!({
                    "fixture_id": r.fixture_id,
                    "status": null,
                    "reason": null,
                    "final_state": null,
                }),
            };
            // Writing to a String cannot fail.
            let _ = writeln!(out, "{obj}");
        }
    } else {
        for f in &findings {
            let _ = writeln!(out, "{f}");
        }
        let _ = writeln!(out, "{summary}");
    }

    let mut stdout = io::stdout().lock();
    if let Err(e) = stdout
        .write_all(out.as_bytes())
        .and_then(|()| stdout.flush())
        // A reader that closed the pipe is not an error; the exit code below still applies.
        && e.kind() != io::ErrorKind::BrokenPipe
    {
        report_error(&format!("error: unable to write output: {e}"));
        return ExitCode::from(2);
    }
    if json {
        for f in &findings {
            report_error(&f.to_string());
        }
        report_error(&summary);
    }

    if findings.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}
