//! Pure-stdlib CLI argument parser and command dispatcher for `cipherrep-refapp`.
//!
//! Zero external CLI dependencies. No network access, no telemetry, and no disk writes unless
//! an explicit `--out <FILE>` path is supplied by the caller.

use std::ffi::{OsStr, OsString};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use cipherrep_sdk::{ExpiryPolicy, RecordClass, RetentionAction, RetentionInput};

use crate::envelope::{MOCK_BANNER, RefAppError, verify_output_safety};
use crate::format::{render_batch, render_envelope};
use crate::onboarding::run_onboarding;
use crate::runner::{
    DEFAULT_MAX_INPUT_BYTES, resolve_fixtures_dir, run_check_str, run_diversity_str, run_doctor,
    run_fixture_target, run_messaging_demo, run_pipeline_str, run_pseudonym_preview,
    run_verify_bundle_str,
};
use crate::scenarios::{run_all_scenarios, run_scenario};
use crate::storage::{read_bounded_utf8, write_atomic_file};

/// Package version reported by `--version`.
pub const CLI_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Parsed CLI command ready for deterministic execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// Print accessible CLI usage help.
    Help,
    /// Print crate version and Stage R-B posture.
    Version,
    /// Print onboarding walkthrough covering roles, selective disclosure vs linkage, D1–D5, and non-goals.
    Onboarding {
        /// Emit `refapp-mock-v0` JSON.
        json: bool,
        /// Optional explicit file path to write output.
        out: Option<PathBuf>,
    },
    /// Run a single curated scenario (`DS-001`..`DS-025`) or all 25 (`--all`).
    RunScenario {
        /// Scenario ID when `--all` is not set.
        scenario_id: Option<String>,
        /// Run all 25 curated scenarios in order.
        all: bool,
        /// Optional fixtures directory override.
        fixtures_dir: Option<PathBuf>,
        /// Emit `refapp-mock-v0` JSON.
        json: bool,
        /// Optional explicit file path to write output.
        out: Option<PathBuf>,
    },
    /// Run any checked-in conformance fixture by `fixture_id` or file path.
    RunFixture {
        /// Fixture ID or path to a `.json` fixture file.
        target: OsString,
        /// Optional fixtures directory override.
        fixtures_dir: Option<PathBuf>,
        /// Emit `refapp-mock-v0` JSON.
        json: bool,
        /// Optional explicit file path to write output.
        out: Option<PathBuf>,
    },
    /// Evaluate mock R0 ratings against a local policy JSON document.
    Check {
        /// Path to policy JSON document.
        policy_path: PathBuf,
        /// Path to input ratings JSON document.
        input_path: PathBuf,
        /// Client supported protocol major version (default `1`).
        supported_major: i64,
        /// Emit `refapp-mock-v0` JSON.
        json: bool,
        /// Optional explicit file path to write output.
        out: Option<PathBuf>,
    },
    /// Evaluate a full P10 noncryptographic verification pipeline JSON document.
    Pipeline {
        /// Path to pipeline JSON input file.
        input_path: PathBuf,
        /// Emit `refapp-mock-v0` JSON.
        json: bool,
        /// Optional explicit file path to write output.
        out: Option<PathBuf>,
    },
    /// Evaluate a P11 relationship-diversity and native-issuance JSON document.
    Diversity {
        /// Path to diversity JSON input file.
        input_path: PathBuf,
        /// Emit `refapp-mock-v0` JSON.
        json: bool,
        /// Optional explicit file path to write output.
        out: Option<PathBuf>,
    },
    /// Evaluate CR-COM-001 conversational expiry vs `ReputationEvidence` preservation.
    MessagingDemo {
        /// Record class (`conversational` or `evidence`).
        record_class: RecordClass,
        /// Expiry policy (`no-expiry`, `after-send:N`, or `after-read:N`).
        policy: ExpiryPolicy,
        /// Tick when record was sent/created.
        sent_at: i64,
        /// Optional tick when record was read.
        read_at: Option<i64>,
        /// Caller-supplied evaluation tick `now`.
        now: i64,
        /// SDK retention action mapped from CLI action.
        action: RetentionAction,
        /// Original CLI action label (`inspect`, `expire`, `purge`).
        cli_action_label: String,
        /// Emit `refapp-mock-v0` JSON.
        json: bool,
        /// Optional explicit file path to write output.
        out: Option<PathBuf>,
    },
    /// Validate opaque domain/audience binding and emit non-unlinkability disclosure (D5 open).
    PseudonymPreview {
        /// Opaque domain identifier.
        domain_id: String,
        /// Opaque verifier audience identifier.
        audience_id: String,
        /// Emit `refapp-mock-v0` JSON.
        json: bool,
        /// Optional explicit file path to write output.
        out: Option<PathBuf>,
    },
    /// Verify a previously exported `refapp-mock-v0` JSON bundle strictly (fail closed).
    VerifyBundle {
        /// Path to exported `refapp-mock-v0` JSON bundle file.
        input_path: PathBuf,
        /// Emit `refapp-mock-v0` JSON.
        json: bool,
        /// Optional explicit file path to write output.
        out: Option<PathBuf>,
    },
    /// Report structured noncryptographic diagnostics, capability inventory, and open gates.
    Doctor {
        /// Emit `refapp-mock-v0` JSON.
        json: bool,
        /// Optional explicit file path to write output.
        out: Option<PathBuf>,
    },
}

/// Complete, accessible CLI help text (always starts with [`MOCK_BANNER`]).
#[must_use]
pub fn help_text() -> String {
    format!(
        r"{MOCK_BANNER}
cipherrep-refapp {CLI_VERSION} — Stage R-B Noncryptographic Reference Application

USAGE:
  cipherrep-refapp <COMMAND> [OPTIONS]
  cipherrep-refapp --help | -h
  cipherrep-refapp --version | -V

COMMANDS:
  onboarding [--json] [--out FILE]
      Structured walkthrough of roles (Holder, Issuer, Aggregator, Verifier),
      selective disclosure vs linkage boundaries, open gates D1-D5, and non-goals.

  run-scenario <DS-001..DS-025 | --all> [--fixtures-dir DIR] [--json] [--out FILE]
      Execute curated Stage R-B demo scenarios via cipherrep-sdk.
      DS-001..DS-020 execute checked-in fixtures; DS-021..DS-025 report GAPs and
      verify D3/D4 fail-closed SDK calls.

  run-fixture <fixture-id-or-path> [--fixtures-dir DIR] [--json] [--out FILE]
      Execute any checked-in fixture via cipherrep-sdk::conformance_run and wrap
      the verdict in refapp-mock-v0.

  check --policy <policy.json> --input <input.json> [--major N] [--json] [--out FILE]
      Load a local policy via cipherrep-sdk::load_policy and evaluate synthetic R0
      ratings via cipherrep-sdk::evaluate_policy (logs rating_count/threshold only).

  pipeline --input <pipeline.json> [--json] [--out FILE]
      Evaluate the full P10 noncryptographic pipeline via cipherrep-sdk::evaluate_pipeline
      (reports gate_pending on CONTINUE; never emits status: VALID).

  diversity --input <diversity.json> [--json] [--out FILE]
      Evaluate P11 candidate relationship-diversity metrics and native-issuance
      provenance via cipherrep-sdk::evaluate_diversity (reports diversity_gate: CONTINUE
      with D1/D3/D4 gate_pending; never emits raw counterparty_id or status: VALID).

  messaging-demo --class <conversational|evidence>
                 --policy <no-expiry|after-send:N|after-read:N>
                 --sent-at N [--read-at N] --now N
                 --action <inspect|expire|purge> [--json] [--out FILE]
      Demonstrate CR-COM-001 conversational expiry vs strict ReputationEvidence
      preservation via cipherrep-sdk::evaluate_retention.

  pseudonym-preview --domain <domain_id> --audience <audience_id> [--json] [--out FILE]
      Validate opaque domain/audience binding via cipherrep-sdk and emit explicit
      selective-disclosure and non-unlinkability disclosures (D5 open).

  verify-bundle --input <bundle.json> [--json] [--out FILE]
      Parse and fail-closed verify an exported refapp-mock-v0 JSON bundle (single
      envelope or batch) against strict I-JSON and anti-overclaim invariants.

  doctor [--json] [--out FILE]
      Emit structured noncryptographic diagnostics, explicit capability inventory,
      open decision gates (D1-D5, UNLICENSED), and non-goals.

EXAMPLES (from the repository root; synthetic data):
  cipherrep-refapp check --policy crates/cipherrep-refapp/examples-data/policy.json --input crates/cipherrep-refapp/examples-data/ratings.json
  cipherrep-refapp pipeline --input tests/fixtures/pipeline/pipe-all-gates-pass-continue.json
  cipherrep-refapp diversity --input crates/cipherrep-refapp/examples-data/diversity.json

SAFETY & PRIVACY BOUNDARIES:
  - Zero cryptography, zero network access, zero telemetry, zero default persistence.
  - Files are written ONLY when --out <FILE> is explicitly provided, using crash-safe
    atomic persistence (unique sibling temp file + sync_all + atomic rename).
  - Raw ratings arrays, counterparty_id values, and challenge values are never printed or logged.
"
    )
}

/// Version string starting with [`MOCK_BANNER`].
#[must_use]
pub fn version_text() -> String {
    format!("{MOCK_BANNER}\ncipherrep-refapp {CLI_VERSION} (Stage R-B MOCK / NONCRYPTOGRAPHIC)\n")
}

/// Parse CLI arguments (excluding `argv[0]`) into a typed [`Command`].
///
/// # Errors
/// Returns [`RefAppError::Usage`] on unknown commands, unknown flags, or missing/invalid arguments.
pub fn parse_args<I, S>(args: I) -> Result<Command, RefAppError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let tokens: Vec<OsString> = args.into_iter().map(|s| s.as_ref().to_owned()).collect();
    let Some(first) = tokens.first() else {
        return Err(RefAppError::Usage(
            "missing command (run `cipherrep-refapp --help` for usage)".to_owned(),
        ));
    };

    let rest = tokens.get(1..).unwrap_or(&[]);
    // A lossy name never equals a command or flag, so non-UTF-8 text ends in a usage error.
    match first.to_string_lossy().as_ref() {
        "-h" | "--help" | "help" => Ok(Command::Help),
        "-V" | "--version" => Ok(Command::Version),
        "onboarding" => parse_onboarding(rest),
        "run-scenario" => parse_run_scenario(rest),
        "run-fixture" => parse_run_fixture(rest),
        "check" => parse_check(rest),
        "pipeline" => parse_pipeline(rest),
        "diversity" => parse_diversity(rest),
        "messaging-demo" => parse_messaging_demo(rest),
        "pseudonym-preview" => parse_pseudonym_preview(rest),
        "verify-bundle" => parse_verify_bundle(rest),
        "doctor" => parse_doctor(rest),
        other => Err(RefAppError::Usage(format!(
            "unknown command `{other}` (run `cipherrep-refapp --help`)"
        ))),
    }
}

/// Execute a parsed [`Command`], returning the safety-verified output text and optional `--out` path.
///
/// # Errors
/// Returns [`RefAppError`] if execution, I/O, or safety verification fails.
pub fn execute_command(cmd: &Command) -> Result<(String, Option<PathBuf>), RefAppError> {
    match cmd {
        Command::Help => {
            let text = help_text();
            verify_output_safety(&text, false)?;
            Ok((text, None))
        }
        Command::Version => {
            let text = version_text();
            verify_output_safety(&text, false)?;
            Ok((text, None))
        }
        Command::Onboarding { json, out } => {
            let env = run_onboarding();
            let rendered = render_envelope(&env, *json)?;
            Ok((rendered, out.clone()))
        }
        Command::RunScenario {
            scenario_id,
            all,
            fixtures_dir,
            json,
            out,
        } => {
            let dir = resolve_fixtures_dir(fixtures_dir.as_deref());
            let rendered = if *all {
                let batch = run_all_scenarios(&dir)?;
                render_batch(&batch, *json)?
            } else {
                let Some(id) = scenario_id.as_deref() else {
                    return Err(RefAppError::Usage(
                        "run-scenario requires <DS-001..DS-025> or --all".to_owned(),
                    ));
                };
                let env = run_scenario(id, &dir)?;
                render_envelope(&env, *json)?
            };
            Ok((rendered, out.clone()))
        }
        Command::RunFixture {
            target,
            fixtures_dir,
            json,
            out,
        } => {
            let dir = resolve_fixtures_dir(fixtures_dir.as_deref());
            let env = run_fixture_target(target, &dir)?;
            let rendered = render_envelope(&env, *json)?;
            Ok((rendered, out.clone()))
        }
        Command::Check {
            policy_path,
            input_path,
            supported_major,
            json,
            out,
        } => {
            let max_bytes = usize::try_from(DEFAULT_MAX_INPUT_BYTES).unwrap_or(1024 * 1024);
            let policy_json = read_bounded_utf8(policy_path, max_bytes, "--policy file")?;
            let input_json = read_bounded_utf8(input_path, max_bytes, "--input file")?;
            let env = run_check_str(&policy_json, &input_json, *supported_major)?;
            let rendered = render_envelope(&env, *json)?;
            Ok((rendered, out.clone()))
        }
        Command::Pipeline {
            input_path,
            json,
            out,
        } => {
            let max_bytes = usize::try_from(DEFAULT_MAX_INPUT_BYTES).unwrap_or(1024 * 1024);
            let pipeline_json = read_bounded_utf8(input_path, max_bytes, "--input pipeline file")?;
            let env = run_pipeline_str(&pipeline_json)?;
            let rendered = render_envelope(&env, *json)?;
            Ok((rendered, out.clone()))
        }
        Command::Diversity {
            input_path,
            json,
            out,
        } => {
            let max_bytes = usize::try_from(DEFAULT_MAX_INPUT_BYTES).unwrap_or(1024 * 1024);
            let diversity_json =
                read_bounded_utf8(input_path, max_bytes, "--input diversity file")?;
            let env = run_diversity_str(&diversity_json)?;
            let rendered = render_envelope(&env, *json)?;
            Ok((rendered, out.clone()))
        }
        Command::MessagingDemo {
            record_class,
            policy,
            sent_at,
            read_at,
            now,
            action,
            cli_action_label,
            json,
            out,
        } => {
            let input = RetentionInput {
                record_class: *record_class,
                policy: *policy,
                sent_at: *sent_at,
                read_at: *read_at,
                now: *now,
                requested_action: *action,
            };
            let env = run_messaging_demo(input, cli_action_label)?;
            let rendered = render_envelope(&env, *json)?;
            Ok((rendered, out.clone()))
        }
        Command::PseudonymPreview {
            domain_id,
            audience_id,
            json,
            out,
        } => {
            let env = run_pseudonym_preview(domain_id, audience_id)?;
            let rendered = render_envelope(&env, *json)?;
            Ok((rendered, out.clone()))
        }
        Command::VerifyBundle {
            input_path,
            json,
            out,
        } => {
            let max_bytes = usize::try_from(DEFAULT_MAX_INPUT_BYTES).unwrap_or(1024 * 1024);
            let bundle_json = read_bounded_utf8(input_path, max_bytes, "--input bundle file")?;
            let env = run_verify_bundle_str(&bundle_json)?;
            let rendered = render_envelope(&env, *json)?;
            Ok((rendered, out.clone()))
        }
        Command::Doctor { json, out } => {
            let env = run_doctor();
            let rendered = render_envelope(&env, *json)?;
            Ok((rendered, out.clone()))
        }
    }
}

/// Binary entrypoint helper reading `std::env::args_os()`, enforcing safety guards, writing
/// optional `--out` file only when explicitly provided, and returning a deterministic `ExitCode`.
pub fn run_from_env() -> ExitCode {
    let args = std::env::args_os().skip(1);
    let result = parse_args(args)
        .and_then(|cmd| execute_command(&cmd))
        .and_then(|(output, out_path)| {
            if let Some(path) = out_path {
                write_explicit_out(&path, &output)?;
            }
            write_stdout(&output)
        });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            // Nothing is left to report to if stderr fails; the exit code still tells the result.
            let _ = writeln!(io::stderr(), "{MOCK_BANNER}\nerror: {err}");
            ExitCode::from(err.exit_code())
        }
    }
}

/// A reader that closed the pipe has what it wanted, so that is not an error.
fn write_stdout(text: &str) -> Result<(), RefAppError> {
    let mut stdout = io::stdout().lock();
    match stdout
        .write_all(text.as_bytes())
        .and_then(|()| stdout.flush())
    {
        Err(err) if err.kind() != io::ErrorKind::BrokenPipe => {
            Err(RefAppError::Io(format!("unable to write output: {err}")))
        }
        _ => Ok(()),
    }
}

fn write_explicit_out(path: &Path, content: &str) -> Result<(), RefAppError> {
    write_atomic_file(path, content.as_bytes())
}

fn next_value<'a>(
    tokens: &'a [OsString],
    idx: &mut usize,
    flag: &str,
) -> Result<&'a OsStr, RefAppError> {
    *idx += 1;
    match tokens.get(*idx) {
        // A following long option or short help flag is not an explicit value.
        // Use a path such as ./--json for a filename that starts with two hyphens.
        // Inspect the native string without losing non-UTF-8 paths or signed numbers.
        Some(v) if v.as_encoded_bytes().starts_with(b"--") || v.as_os_str() == OsStr::new("-h") => {
            Err(RefAppError::Usage(format!(
                "flag `{flag}` requires a value, not another option"
            )))
        }
        Some(v) if !v.is_empty() => Ok(v.as_os_str()),
        _ => Err(RefAppError::Usage(format!(
            "flag `{flag}` requires a non-empty value"
        ))),
    }
}

fn next_text<'a>(
    tokens: &'a [OsString],
    idx: &mut usize,
    flag: &str,
) -> Result<&'a str, RefAppError> {
    next_value(tokens, idx, flag)?
        .to_str()
        .ok_or_else(|| RefAppError::Usage(format!("flag `{flag}` requires a UTF-8 value")))
}

fn parse_i64_value(raw: &str, flag: &str) -> Result<i64, RefAppError> {
    raw.parse::<i64>()
        .map_err(|_| RefAppError::Usage(format!("flag `{flag}` requires a valid 64-bit integer")))
}

fn parse_onboarding(tokens: &[OsString]) -> Result<Command, RefAppError> {
    let mut json = false;
    let mut out = None;
    let mut i = 0;
    while let Some(tok) = tokens.get(i) {
        match tok.to_string_lossy().as_ref() {
            "-h" | "--help" => return Ok(Command::Help),
            "--json" => json = true,
            "--out" => out = Some(PathBuf::from(next_value(tokens, &mut i, "--out")?)),
            other => {
                return Err(RefAppError::Usage(format!(
                    "unexpected argument `{other}` for `onboarding`"
                )));
            }
        }
        i += 1;
    }
    Ok(Command::Onboarding { json, out })
}

fn parse_run_scenario(tokens: &[OsString]) -> Result<Command, RefAppError> {
    let mut scenario_id: Option<String> = None;
    let mut all = false;
    let mut fixtures_dir = None;
    let mut json = false;
    let mut out = None;
    let mut i = 0;
    while let Some(tok) = tokens.get(i) {
        match tok.to_string_lossy().as_ref() {
            "-h" | "--help" => return Ok(Command::Help),
            "--all" => all = true,
            "--json" => json = true,
            "--fixtures-dir" => {
                fixtures_dir = Some(PathBuf::from(next_value(tokens, &mut i, "--fixtures-dir")?));
            }
            "--out" => out = Some(PathBuf::from(next_value(tokens, &mut i, "--out")?)),
            other if other.starts_with('-') => {
                return Err(RefAppError::Usage(format!(
                    "unknown flag `{other}` for `run-scenario`"
                )));
            }
            other => {
                if scenario_id.is_some() {
                    return Err(RefAppError::Usage(
                        "run-scenario accepts at most one scenario ID".to_owned(),
                    ));
                }
                let Some(id) = tok.to_str() else {
                    return Err(RefAppError::Usage(format!(
                        "scenario ID `{other}` is not UTF-8"
                    )));
                };
                scenario_id = Some(id.to_owned());
            }
        }
        i += 1;
    }
    if all && scenario_id.is_some() {
        return Err(RefAppError::Usage(
            "run-scenario accepts either a scenario ID or --all, not both".to_owned(),
        ));
    }
    if !all && scenario_id.is_none() {
        return Err(RefAppError::Usage(
            "run-scenario requires <DS-001..DS-025> or --all".to_owned(),
        ));
    }
    Ok(Command::RunScenario {
        scenario_id,
        all,
        fixtures_dir,
        json,
        out,
    })
}

fn parse_run_fixture(tokens: &[OsString]) -> Result<Command, RefAppError> {
    let mut target: Option<OsString> = None;
    let mut fixtures_dir = None;
    let mut json = false;
    let mut out = None;
    let mut i = 0;
    while let Some(tok) = tokens.get(i) {
        match tok.to_string_lossy().as_ref() {
            "-h" | "--help" => return Ok(Command::Help),
            "--json" => json = true,
            "--fixtures-dir" => {
                fixtures_dir = Some(PathBuf::from(next_value(tokens, &mut i, "--fixtures-dir")?));
            }
            "--out" => out = Some(PathBuf::from(next_value(tokens, &mut i, "--out")?)),
            other if other.starts_with('-') => {
                return Err(RefAppError::Usage(format!(
                    "unknown flag `{other}` for `run-fixture`"
                )));
            }
            _ => {
                if target.is_some() {
                    return Err(RefAppError::Usage(
                        "run-fixture accepts exactly one <fixture-id-or-path>".to_owned(),
                    ));
                }
                target = Some(tok.clone());
            }
        }
        i += 1;
    }
    let Some(target) = target else {
        return Err(RefAppError::Usage(
            "run-fixture requires <fixture-id-or-path>".to_owned(),
        ));
    };
    Ok(Command::RunFixture {
        target,
        fixtures_dir,
        json,
        out,
    })
}

fn parse_check(tokens: &[OsString]) -> Result<Command, RefAppError> {
    let mut policy_path = None;
    let mut input_path = None;
    let mut supported_major = 1_i64;
    let mut json = false;
    let mut out = None;
    let mut i = 0;
    while let Some(tok) = tokens.get(i) {
        match tok.to_string_lossy().as_ref() {
            "-h" | "--help" => return Ok(Command::Help),
            "--policy" => {
                policy_path = Some(PathBuf::from(next_value(tokens, &mut i, "--policy")?));
            }
            "--input" => {
                input_path = Some(PathBuf::from(next_value(tokens, &mut i, "--input")?));
            }
            "--major" => {
                let raw = next_text(tokens, &mut i, "--major")?;
                supported_major = parse_i64_value(raw, "--major")?;
            }
            "--json" => json = true,
            "--out" => out = Some(PathBuf::from(next_value(tokens, &mut i, "--out")?)),
            other => {
                return Err(RefAppError::Usage(format!(
                    "unexpected argument `{other}` for `check`"
                )));
            }
        }
        i += 1;
    }
    let Some(policy_path) = policy_path else {
        return Err(RefAppError::Usage(
            "check requires --policy <policy.json>".to_owned(),
        ));
    };
    let Some(input_path) = input_path else {
        return Err(RefAppError::Usage(
            "check requires --input <input.json>".to_owned(),
        ));
    };
    Ok(Command::Check {
        policy_path,
        input_path,
        supported_major,
        json,
        out,
    })
}

fn parse_pipeline(tokens: &[OsString]) -> Result<Command, RefAppError> {
    let mut input_path = None;
    let mut json = false;
    let mut out = None;
    let mut i = 0;
    while let Some(tok) = tokens.get(i) {
        match tok.to_string_lossy().as_ref() {
            "-h" | "--help" => return Ok(Command::Help),
            "--input" => {
                input_path = Some(PathBuf::from(next_value(tokens, &mut i, "--input")?));
            }
            "--json" => json = true,
            "--out" => out = Some(PathBuf::from(next_value(tokens, &mut i, "--out")?)),
            other => {
                return Err(RefAppError::Usage(format!(
                    "unexpected argument `{other}` for `pipeline`"
                )));
            }
        }
        i += 1;
    }
    let Some(input_path) = input_path else {
        return Err(RefAppError::Usage(
            "pipeline requires --input <pipeline.json>".to_owned(),
        ));
    };
    Ok(Command::Pipeline {
        input_path,
        json,
        out,
    })
}

fn parse_diversity(tokens: &[OsString]) -> Result<Command, RefAppError> {
    let mut input_path = None;
    let mut json = false;
    let mut out = None;
    let mut i = 0;
    while let Some(tok) = tokens.get(i) {
        match tok.to_string_lossy().as_ref() {
            "-h" | "--help" => return Ok(Command::Help),
            "--input" => {
                input_path = Some(PathBuf::from(next_value(tokens, &mut i, "--input")?));
            }
            "--json" => json = true,
            "--out" => out = Some(PathBuf::from(next_value(tokens, &mut i, "--out")?)),
            other => {
                return Err(RefAppError::Usage(format!(
                    "unexpected argument `{other}` for `diversity`"
                )));
            }
        }
        i += 1;
    }
    let Some(input_path) = input_path else {
        return Err(RefAppError::Usage(
            "diversity requires --input <diversity.json>".to_owned(),
        ));
    };
    Ok(Command::Diversity {
        input_path,
        json,
        out,
    })
}

fn parse_messaging_demo(tokens: &[OsString]) -> Result<Command, RefAppError> {
    let mut record_class = None;
    let mut policy = None;
    let mut sent_at = None;
    let mut read_at = None;
    let mut now = None;
    let mut action_pair: Option<(RetentionAction, String)> = None;
    let mut json = false;
    let mut out = None;
    let mut i = 0;
    while let Some(tok) = tokens.get(i) {
        match tok.to_string_lossy().as_ref() {
            "-h" | "--help" => return Ok(Command::Help),
            "--class" => {
                let raw = next_text(tokens, &mut i, "--class")?;
                record_class = Some(match raw {
                    "conversational" | "conversational_message" => {
                        RecordClass::ConversationalMessage
                    }
                    "evidence" | "reputation_evidence" => RecordClass::ReputationEvidence,
                    _ => {
                        return Err(RefAppError::Usage(
                            "--class must be `conversational` or `evidence`".to_owned(),
                        ));
                    }
                });
            }
            "--policy" => {
                let raw = next_text(tokens, &mut i, "--policy")?;
                policy = Some(parse_expiry_policy(raw)?);
            }
            "--sent-at" => {
                let raw = next_text(tokens, &mut i, "--sent-at")?;
                sent_at = Some(parse_i64_value(raw, "--sent-at")?);
            }
            "--read-at" => {
                let raw = next_text(tokens, &mut i, "--read-at")?;
                read_at = Some(parse_i64_value(raw, "--read-at")?);
            }
            "--now" => {
                let raw = next_text(tokens, &mut i, "--now")?;
                now = Some(parse_i64_value(raw, "--now")?);
            }
            "--action" => {
                let raw = next_text(tokens, &mut i, "--action")?;
                let mapped = match raw {
                    "inspect" | "evaluate" | "expire" => RetentionAction::Evaluate,
                    "purge" => RetentionAction::Purge,
                    _ => {
                        return Err(RefAppError::Usage(
                            "--action must be `inspect`, `expire`, or `purge`".to_owned(),
                        ));
                    }
                };
                action_pair = Some((mapped, raw.to_owned()));
            }
            "--json" => json = true,
            "--out" => out = Some(PathBuf::from(next_value(tokens, &mut i, "--out")?)),
            other => {
                return Err(RefAppError::Usage(format!(
                    "unexpected argument `{other}` for `messaging-demo`"
                )));
            }
        }
        i += 1;
    }

    let Some(record_class) = record_class else {
        return Err(RefAppError::Usage(
            "messaging-demo requires --class <conversational|evidence>".to_owned(),
        ));
    };
    let Some(policy) = policy else {
        return Err(RefAppError::Usage(
            "messaging-demo requires --policy <no-expiry|after-send:N|after-read:N>".to_owned(),
        ));
    };
    let Some(sent_at) = sent_at else {
        return Err(RefAppError::Usage(
            "messaging-demo requires --sent-at N".to_owned(),
        ));
    };
    let Some(now) = now else {
        return Err(RefAppError::Usage(
            "messaging-demo requires --now N".to_owned(),
        ));
    };
    let Some((action, cli_action_label)) = action_pair else {
        return Err(RefAppError::Usage(
            "messaging-demo requires --action <inspect|expire|purge>".to_owned(),
        ));
    };

    Ok(Command::MessagingDemo {
        record_class,
        policy,
        sent_at,
        read_at,
        now,
        action,
        cli_action_label,
        json,
        out,
    })
}

fn parse_expiry_policy(raw: &str) -> Result<ExpiryPolicy, RefAppError> {
    if raw == "no-expiry" || raw == "no_expiry" {
        return Ok(ExpiryPolicy::NoExpiry);
    }
    if let Some(ttl_str) = raw
        .strip_prefix("after-send:")
        .or_else(|| raw.strip_prefix("after_send:"))
    {
        let ttl = parse_i64_value(ttl_str, "--policy after-send")?;
        return Ok(ExpiryPolicy::AfterSend { ttl });
    }
    if let Some(ttl_str) = raw
        .strip_prefix("after-read:")
        .or_else(|| raw.strip_prefix("after_read:"))
    {
        let ttl = parse_i64_value(ttl_str, "--policy after-read")?;
        return Ok(ExpiryPolicy::AfterRead { ttl });
    }
    Err(RefAppError::Usage(
        "--policy must be `no-expiry`, `after-send:N`, or `after-read:N`".to_owned(),
    ))
}

fn parse_pseudonym_preview(tokens: &[OsString]) -> Result<Command, RefAppError> {
    let mut domain_id = None;
    let mut audience_id = None;
    let mut json = false;
    let mut out = None;
    let mut i = 0;
    while let Some(tok) = tokens.get(i) {
        match tok.to_string_lossy().as_ref() {
            "-h" | "--help" => return Ok(Command::Help),
            "--domain" => {
                domain_id = Some(next_text(tokens, &mut i, "--domain")?.to_owned());
            }
            "--audience" => {
                audience_id = Some(next_text(tokens, &mut i, "--audience")?.to_owned());
            }
            "--json" => json = true,
            "--out" => out = Some(PathBuf::from(next_value(tokens, &mut i, "--out")?)),
            other => {
                return Err(RefAppError::Usage(format!(
                    "unexpected argument `{other}` for `pseudonym-preview`"
                )));
            }
        }
        i += 1;
    }
    let Some(domain_id) = domain_id else {
        return Err(RefAppError::Usage(
            "pseudonym-preview requires --domain <domain_id>".to_owned(),
        ));
    };
    let Some(audience_id) = audience_id else {
        return Err(RefAppError::Usage(
            "pseudonym-preview requires --audience <audience_id>".to_owned(),
        ));
    };
    Ok(Command::PseudonymPreview {
        domain_id,
        audience_id,
        json,
        out,
    })
}

fn parse_verify_bundle(tokens: &[OsString]) -> Result<Command, RefAppError> {
    let mut input_path = None;
    let mut json = false;
    let mut out = None;
    let mut i = 0;
    while let Some(tok) = tokens.get(i) {
        match tok.to_string_lossy().as_ref() {
            "-h" | "--help" => return Ok(Command::Help),
            "--input" => {
                input_path = Some(PathBuf::from(next_value(tokens, &mut i, "--input")?));
            }
            "--json" => json = true,
            "--out" => out = Some(PathBuf::from(next_value(tokens, &mut i, "--out")?)),
            other => {
                return Err(RefAppError::Usage(format!(
                    "unexpected argument `{other}` for `verify-bundle`"
                )));
            }
        }
        i += 1;
    }
    let Some(input_path) = input_path else {
        return Err(RefAppError::Usage(
            "verify-bundle requires --input <bundle.json>".to_owned(),
        ));
    };
    Ok(Command::VerifyBundle {
        input_path,
        json,
        out,
    })
}

fn parse_doctor(tokens: &[OsString]) -> Result<Command, RefAppError> {
    let mut json = false;
    let mut out = None;
    let mut i = 0;
    while let Some(tok) = tokens.get(i) {
        match tok.to_string_lossy().as_ref() {
            "-h" | "--help" => return Ok(Command::Help),
            "--json" => json = true,
            "--out" => out = Some(PathBuf::from(next_value(tokens, &mut i, "--out")?)),
            other => {
                return Err(RefAppError::Usage(format!(
                    "unexpected argument `{other}` for `doctor`"
                )));
            }
        }
        i += 1;
    }
    Ok(Command::Doctor { json, out })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn parses_all_subcommands_and_rejects_bad_flags() {
        assert_eq!(parse_args(["--help"]).unwrap(), Command::Help);
        assert_eq!(parse_args(["-V"]).unwrap(), Command::Version);
        assert!(matches!(
            parse_args(["onboarding", "--json"]).unwrap(),
            Command::Onboarding {
                json: true,
                out: None
            }
        ));
        assert!(matches!(
            parse_args(["run-scenario", "--all", "--json"]).unwrap(),
            Command::RunScenario {
                all: true,
                scenario_id: None,
                json: true,
                ..
            }
        ));
        assert!(matches!(
            parse_args(["verify-bundle", "--input", "bundle.json", "--json"]).unwrap(),
            Command::VerifyBundle {
                json: true,
                out: None,
                ..
            }
        ));
        assert!(matches!(
            parse_args(["diversity", "--input", "diversity.json", "--json"]).unwrap(),
            Command::Diversity {
                json: true,
                out: None,
                ..
            }
        ));
        assert!(matches!(
            parse_args(["doctor", "--json"]).unwrap(),
            Command::Doctor {
                json: true,
                out: None
            }
        ));
        assert!(parse_args(["diversity"]).is_err());
        assert!(parse_args(["diversity", "--unknown"]).is_err());
        assert!(parse_args(["verify-bundle"]).is_err());
        assert!(parse_args(["verify-bundle", "--unknown"]).is_err());
        assert!(parse_args(["doctor", "--unknown"]).is_err());
        assert!(parse_args(["run-scenario", "DS-001", "--all"]).is_err());
        assert!(parse_args(["run-scenario"]).is_err());
        assert!(parse_args(["unknown-cmd"]).is_err());
        assert!(parse_args::<[&str; 0], &str>([]).is_err());
    }

    #[test]
    fn value_flags_do_not_consume_following_options() {
        for args in [
            ["doctor", "--out", "--json"],
            ["verify-bundle", "--input", "--json"],
            ["doctor", "--out", "-h"],
            ["doctor", "--out", "--unknown"],
        ] {
            assert!(matches!(parse_args(args), Err(RefAppError::Usage(_))));
        }
        assert_eq!(
            parse_args(["doctor", "--out", "./--json"]).unwrap(),
            Command::Doctor {
                json: false,
                out: Some(PathBuf::from("./--json")),
            }
        );
        assert!(matches!(
            parse_args([
                "messaging-demo",
                "--class",
                "conversational",
                "--policy",
                "no-expiry",
                "--sent-at",
                "-2",
                "--now",
                "-1",
                "--action",
                "inspect",
            ])
            .unwrap(),
            Command::MessagingDemo {
                sent_at: -2,
                now: -1,
                ..
            }
        ));
    }

    #[test]
    fn parses_messaging_demo_policies() {
        let cmd = parse_args([
            "messaging-demo",
            "--class",
            "conversational",
            "--policy",
            "after-read:30",
            "--sent-at",
            "1000",
            "--read-at",
            "1010",
            "--now",
            "1040",
            "--action",
            "purge",
        ])
        .unwrap();
        assert!(matches!(
            cmd,
            Command::MessagingDemo {
                record_class: RecordClass::ConversationalMessage,
                policy: ExpiryPolicy::AfterRead { ttl: 30 },
                sent_at: 1000,
                read_at: Some(1010),
                now: 1040,
                action: RetentionAction::Purge,
                ..
            }
        ));
    }
}
