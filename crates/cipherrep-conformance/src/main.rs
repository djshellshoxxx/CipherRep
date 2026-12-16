//! CLI for the Rust conformance runner. Noncryptographic mock profiles only.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::path::PathBuf;
use std::process::ExitCode;

use cipherrep_conformance::runner::{RunOptions, run};

const USAGE: &str = "usage: cipherrep-conformance [--fixtures DIR] [--profiles P1,P2] [--json]";

fn usage_error() -> ExitCode {
    eprintln!("{USAGE}");
    ExitCode::from(2)
}

fn main() -> ExitCode {
    let mut dir = PathBuf::from("tests/fixtures");
    let mut opts = RunOptions::default();
    let mut json = false;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--fixtures" => match args.next() {
                Some(v) => dir = PathBuf::from(v),
                None => return usage_error(),
            },
            "--profiles" => match args.next() {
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
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };

    let findings = report.findings();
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
            println!("{obj}");
        }
        for f in &findings {
            eprintln!("{f}");
        }
        eprintln!(
            "rust: checked {} fixture(s); {} finding(s)",
            report.checked(),
            findings.len()
        );
    } else {
        for f in &findings {
            println!("{f}");
        }
        println!(
            "rust: checked {} fixture(s); {} finding(s)",
            report.checked(),
            findings.len()
        );
    }

    if findings.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}
