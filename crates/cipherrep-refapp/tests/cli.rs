//! End-to-end CLI integration tests invoking the compiled `cipherrep-refapp` binary.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

use cipherrep_refapp::{MOCK_BANNER, MOCK_CRYPTO, MOCK_MODE, MOCK_SCHEMA};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempFileGuard(PathBuf);

impl TempFileGuard {
    fn new(name: &str) -> Self {
        let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("cipherrep-refapp-test-{pid}-{seq}-{name}"));
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_cipherrep-refapp"))
}

fn fixtures_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures")
}

fn run_cli(args: &[&str]) -> Output {
    bin().args(args).output().expect("failed to execute binary")
}

#[test]
fn help_version_and_onboarding_start_with_mock_banner() {
    for flag in ["--help", "-h", "--version", "-V"] {
        let out = run_cli(&[flag]);
        assert!(out.status.success(), "{flag} failed");
        let stdout = String::from_utf8(out.stdout).unwrap();
        assert_eq!(stdout.lines().next(), Some(MOCK_BANNER), "{flag}");
        if flag.contains('h') {
            assert!(
                stdout
                    .lines()
                    .any(|l| l == "  onboarding [--json] [--out FILE]"),
                "help lost its indentation: {stdout}"
            );
        }
    }

    let onboard_h = run_cli(&["onboarding"]);
    assert!(onboard_h.status.success());
    let h_str = String::from_utf8(onboard_h.stdout).unwrap();
    assert_eq!(h_str.lines().next(), Some(MOCK_BANNER));
    assert!(h_str.contains("Holder"));
    assert!(h_str.contains("Aggregator"));
    assert!(h_str.contains("Sybil"));

    let onboard_j = run_cli(&["onboarding", "--json"]);
    assert!(onboard_j.status.success());
    let j_val: serde_json::Value =
        serde_json::from_str(&String::from_utf8(onboard_j.stdout).unwrap()).unwrap();
    assert_eq!(j_val["schema"], MOCK_SCHEMA);
    assert_eq!(j_val["mode"], MOCK_MODE);
    assert_eq!(j_val["crypto"], MOCK_CRYPTO);
    assert!(j_val["suite_id"].is_null());
    assert_eq!(j_val["banner"], MOCK_BANNER);
}

#[test]
fn cli_runs_all_25_scenarios_individually_and_in_all_batch_mode() {
    let fdir = fixtures_dir();
    let fdir_str = fdir.to_str().unwrap();

    for n in 1..=25 {
        let id = format!("DS-{n:03}");
        // Human mode
        let h_out = run_cli(&["run-scenario", &id, "--fixtures-dir", fdir_str]);
        assert!(
            h_out.status.success(),
            "scenario {id} human failed: {}",
            String::from_utf8_lossy(&h_out.stderr)
        );
        let h_str = String::from_utf8(h_out.stdout).unwrap();
        assert_eq!(h_str.lines().next(), Some(MOCK_BANNER), "{id}");
        assert!(!h_str.contains("status: VALID"), "{id}");
        assert!(!h_str.contains("status: CONTINUE"), "{id}");

        // JSON mode
        let j_out = run_cli(&["run-scenario", &id, "--fixtures-dir", fdir_str, "--json"]);
        assert!(j_out.status.success(), "scenario {id} json failed");
        let j_val: serde_json::Value =
            serde_json::from_str(&String::from_utf8(j_out.stdout).unwrap()).unwrap();
        assert_eq!(j_val["schema"], MOCK_SCHEMA, "{id}");
        assert_eq!(j_val["mode"], MOCK_MODE, "{id}");
        assert_eq!(j_val["crypto"], MOCK_CRYPTO, "{id}");
        assert!(j_val["suite_id"].is_null(), "{id}");
        assert_eq!(j_val["banner"], MOCK_BANNER, "{id}");
        assert_eq!(j_val["scenario_id"], id);
        assert_ne!(j_val["status"], "VALID", "{id}");
        assert_ne!(j_val["status"], "CONTINUE", "{id}");
    }

    // Batch --all --json
    let all_json = run_cli(&[
        "run-scenario",
        "--all",
        "--fixtures-dir",
        fdir_str,
        "--json",
    ]);
    assert!(all_json.status.success());
    let batch: serde_json::Value =
        serde_json::from_str(&String::from_utf8(all_json.stdout).unwrap()).unwrap();
    assert_eq!(batch["schema"], MOCK_SCHEMA);
    assert_eq!(batch["scenario_count"], 25);
    assert_eq!(batch["fixture_backed_count"], 20);
    assert_eq!(batch["gap_count"], 5);
    assert_eq!(batch["scenarios"][0]["arithmetic_gate"], "PASS");
    assert!(batch["scenarios"][0]["status"].is_null());
    assert_eq!(batch["scenarios"][20]["gap"], "GAP-D");
    assert_eq!(batch["scenarios"][21]["gap"], "GAP-R");
    assert_eq!(batch["scenarios"][22]["gap"], "GAP-C");
    assert_eq!(batch["scenarios"][23]["gap"], "GAP-C");
    assert_eq!(batch["scenarios"][24]["gap"], "GAP-T");

    // Batch --all human
    let all_human = run_cli(&["run-scenario", "--all", "--fixtures-dir", fdir_str]);
    assert!(all_human.status.success());
    let all_h_str = String::from_utf8(all_human.stdout).unwrap();
    assert_eq!(all_h_str.lines().next(), Some(MOCK_BANNER));
    assert!(all_h_str.contains("DS-001"));
    assert!(all_h_str.contains("DS-025"));
}

#[test]
fn cli_run_fixture_by_id_and_by_path() {
    let fdir = fixtures_dir();
    let fdir_str = fdir.to_str().unwrap();

    // By fixture ID
    let out = run_cli(&[
        "run-fixture",
        "arithmetic-spec-pass-1800-of-20",
        "--fixtures-dir",
        fdir_str,
        "--json",
    ]);
    assert!(out.status.success());
    let v: serde_json::Value =
        serde_json::from_str(&String::from_utf8(out.stdout).unwrap()).unwrap();
    assert!(v["status"].is_null());
    assert_eq!(v["arithmetic_gate"], "PASS");
    assert_eq!(v["fixture_id"], "arithmetic-spec-pass-1800-of-20");

    // By direct file path
    let direct = fdir.join("retention/ret-evidence-no-expiry-purge-rejected.json");
    let out_p = run_cli(&["run-fixture", direct.to_str().unwrap(), "--json"]);
    assert!(out_p.status.success());
    let vp: serde_json::Value =
        serde_json::from_str(&String::from_utf8(out_p.stdout).unwrap()).unwrap();
    assert!(vp["status"].is_null());
    assert_eq!(vp["lifecycle_gate"], "INVALID");
    assert_eq!(vp["reason"], "POLICY_MISMATCH");
}

#[test]
fn cli_check_and_pipeline_and_explicit_out_file() {
    let pol_file = TempFileGuard::new("policy.json");
    let inp_file = TempFileGuard::new("ratings.json");
    let out_file = TempFileGuard::new("out.json");

    fs::write(
        pol_file.path(),
        r#"{
            "policy_id": "market-trade-v1",
            "domain_id": "marketplace.trade",
            "audience_id": "verifier-1",
            "allowed_suites": ["suite-a"],
            "threshold": 90,
            "minimum_count": 3,
            "max_snapshot_age": 100,
            "protocol_major": 1
        }"#,
    )
    .unwrap();
    fs::write(inp_file.path(), r#"{"ratings": [93, 87, 96]}"#).unwrap();

    let out = run_cli(&[
        "check",
        "--policy",
        pol_file.path().to_str().unwrap(),
        "--input",
        inp_file.path().to_str().unwrap(),
        "--json",
        "--out",
        out_file.path().to_str().unwrap(),
    ]);
    assert!(out.status.success());
    let stdout = String::from_utf8(out.stdout).unwrap();
    let written = fs::read_to_string(out_file.path()).unwrap();
    assert_eq!(stdout, written);

    // Privacy check: individual rating values 93, 87, 96 must NEVER appear
    assert!(!stdout.contains("93"));
    assert!(!stdout.contains("87"));
    assert!(!stdout.contains("96"));

    let v: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert!(v["status"].is_null());
    assert_eq!(v["arithmetic_gate"], "PASS");
    assert_eq!(v["summary"]["rating_count"], 3);
    assert_eq!(v["summary"]["threshold"], 90);

    // Pipeline command on checked-in P10 fixture
    let pipe_fixture = fixtures_dir().join("pipeline/pipe-all-gates-pass-continue.json");
    let pipe_out = run_cli(&[
        "pipeline",
        "--input",
        pipe_fixture.to_str().unwrap(),
        "--json",
    ]);
    assert!(pipe_out.status.success());
    let pipe_str = String::from_utf8(pipe_out.stdout).unwrap();
    assert!(!pipe_str.contains("c-new"), "challenge_id must be redacted");
    assert!(
        !pipe_str.contains("c-old"),
        "seen_challenges must be redacted"
    );
    let pv: serde_json::Value = serde_json::from_str(&pipe_str).unwrap();
    assert!(pv["status"].is_null());
    assert_eq!(pv["pipeline_gate"], "CONTINUE");
    assert_eq!(
        pv["gate_pending"],
        serde_json::json!(["D3-cryptographic-verification", "D4-canonical-wire"])
    );
}

#[test]
fn cli_messaging_demo_conversational_expiry_and_evidence_purge_rejection() {
    // Conversational message expires and purges cleanly
    let exp_out = run_cli(&[
        "messaging-demo",
        "--class",
        "conversational",
        "--policy",
        "after-send:60",
        "--sent-at",
        "1000",
        "--now",
        "1060",
        "--action",
        "expire",
        "--json",
    ]);
    assert!(exp_out.status.success());
    let ev: serde_json::Value =
        serde_json::from_str(&String::from_utf8(exp_out.stdout).unwrap()).unwrap();
    assert!(ev["status"].is_null());
    assert_eq!(ev["lifecycle_gate"], "CONTINUE");
    assert_eq!(ev["final_state"], "expired_purge_eligible");
    assert_eq!(ev["summary"]["evidence_preserved"], false);

    let purge_out = run_cli(&[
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
    ]);
    assert!(purge_out.status.success());
    let p_str = String::from_utf8(purge_out.stdout).unwrap();
    assert_eq!(p_str.lines().next(), Some(MOCK_BANNER));
    assert!(p_str.contains("lifecycle_gate: CONTINUE"));
    assert!(p_str.contains("final_state: purged"));
    assert!(p_str.contains("Local-only erasure"));

    // ReputationEvidence purge MUST be rejected with POLICY_MISMATCH
    let ev_reject = run_cli(&[
        "messaging-demo",
        "--class",
        "evidence",
        "--policy",
        "no-expiry",
        "--sent-at",
        "1000",
        "--now",
        "5000",
        "--action",
        "purge",
        "--json",
    ]);
    assert!(ev_reject.status.success());
    let rej: serde_json::Value =
        serde_json::from_str(&String::from_utf8(ev_reject.stdout).unwrap()).unwrap();
    assert!(rej["status"].is_null());
    assert_eq!(rej["lifecycle_gate"], "INVALID");
    assert_eq!(rej["reason"], "POLICY_MISMATCH");
    assert_eq!(rej["summary"]["evidence_preserved"], true);
}

#[test]
fn cli_pseudonym_preview_emits_d5_non_unlinkability_disclosure() {
    let out = run_cli(&[
        "pseudonym-preview",
        "--domain",
        "marketplace.trade",
        "--audience",
        "verifier-1",
        "--json",
    ]);
    assert!(out.status.success());
    let v: serde_json::Value =
        serde_json::from_str(&String::from_utf8(out.stdout).unwrap()).unwrap();
    assert!(v["status"].is_null());
    assert_eq!(v["pipeline_gate"], "CONTINUE");
    assert_eq!(v["summary"]["unlinkability_guaranteed"], false);
    let disclosures = v["disclosures"].as_array().unwrap();
    assert!(
        disclosures
            .iter()
            .any(|d| d.as_str().unwrap().contains("D5"))
    );
    assert!(
        disclosures
            .iter()
            .any(|d| d.as_str().unwrap().contains("NOT guarantee unlinkability"))
    );
}

#[test]
fn cli_exits_nonzero_on_malformed_inputs_and_bad_arguments() {
    let bad_cases: &[&[&str]] = &[
        &[],
        &["nonexistent-subcommand"],
        &["run-scenario"],
        &["run-scenario", "DS-999"],
        &["run-scenario", "DS-001", "--all"],
        &["run-fixture", "does-not-exist-fixture"],
        &[
            "check",
            "--policy",
            "missing-policy.json",
            "--input",
            "missing-input.json",
        ],
        &["pipeline", "--input", "missing-pipeline.json"],
        &[
            "messaging-demo",
            "--class",
            "unknown-class",
            "--policy",
            "no-expiry",
            "--sent-at",
            "100",
            "--now",
            "200",
            "--action",
            "inspect",
        ],
        &[
            "messaging-demo",
            "--class",
            "conversational",
            "--policy",
            "bad-policy-syntax",
            "--sent-at",
            "100",
            "--now",
            "200",
            "--action",
            "inspect",
        ],
        &[
            "pseudonym-preview",
            "--domain",
            "",
            "--audience",
            "verifier-1",
        ],
        &["onboarding", "--unknown-flag"],
    ];

    for args in bad_cases {
        let out = run_cli(args);
        assert!(
            !out.status.success(),
            "expected nonzero exit for args {args:?}, got success"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            stderr.lines().next(),
            Some(MOCK_BANNER),
            "stderr missing MOCK banner for args {args:?}"
        );
    }

    // Malformed JSON file passed to `pipeline`
    let bad_json = TempFileGuard::new("malformed.json");
    fs::write(bad_json.path(), r#"{"version": 1, "version": 2}"#).unwrap();
    let out = run_cli(&["pipeline", "--input", bad_json.path().to_str().unwrap()]);
    assert!(!out.status.success());
}

// apps/refapp-web's tests require the Studio export to equal this sample byte for byte.
#[test]
fn cli_verify_bundle_accepts_the_web_studio_export() {
    let sample = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/studio-export.sample.json");
    let out = run_cli(&[
        "verify-bundle",
        "--input",
        sample.to_str().unwrap(),
        "--json",
    ]);
    assert!(
        out.status.success(),
        "verify-bundle rejected the Web Studio export: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["summary"]["bundle_kind"], "batch");
    assert_eq!(v["summary"]["item_count"], 25);
}

#[test]
fn cli_verify_bundle_rejects_a_studio_export_that_claims_authorization() {
    let sample = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/studio-export.sample.json");
    let genuine = fs::read_to_string(sample).unwrap();
    let marker = "\"authorizesClaim\": false";
    assert!(genuine.contains(marker));
    let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let path = std::env::temp_dir().join(format!("cipherrep-refapp-cli-claim-{pid}-{seq}.json"));
    for forged in ["true", "\"false\"", "null", "0"] {
        let text = genuine.replacen(marker, &format!("\"authorizesClaim\": {forged}"), 1);
        fs::write(&path, text).unwrap();
        let out = run_cli(&["verify-bundle", "--input", path.to_str().unwrap(), "--json"]);
        assert_eq!(out.status.code(), Some(3), "authorizesClaim: {forged}");
    }
    fs::remove_file(&path).unwrap();
}

#[test]
fn cli_export_all_scenarios_and_verify_bundle_roundtrip_and_tamper_rejection() {
    let fdir = fixtures_dir();
    let fdir_str = fdir.to_str().unwrap();

    let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let work_dir = std::env::temp_dir().join(format!("cipherrep-refapp-cli-bundle-{pid}-{seq}"));
    fs::create_dir_all(&work_dir).unwrap();

    let bundle_path = work_dir.join("all-scenarios.json");
    let bundle_str = bundle_path.to_str().unwrap();

    // Export all 25 scenarios via atomic --out
    let export_out = run_cli(&[
        "run-scenario",
        "--all",
        "--fixtures-dir",
        fdir_str,
        "--json",
        "--out",
        bundle_str,
    ]);
    assert!(
        export_out.status.success(),
        "export failed: {}",
        String::from_utf8_lossy(&export_out.stderr)
    );

    // Ensure zero .tmp siblings remain in work_dir
    let leftover_tmp = fs::read_dir(&work_dir)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_str().is_some_and(|n| n.ends_with(".tmp")))
        .count();
    assert_eq!(leftover_tmp, 0);

    // Verify exported bundle (JSON mode)
    let verify_j = run_cli(&["verify-bundle", "--input", bundle_str, "--json"]);
    assert!(
        verify_j.status.success(),
        "verify-bundle --json failed: {}",
        String::from_utf8_lossy(&verify_j.stderr)
    );
    let vj: serde_json::Value =
        serde_json::from_str(&String::from_utf8(verify_j.stdout).unwrap()).unwrap();
    assert_eq!(vj["schema"], MOCK_SCHEMA);
    assert_eq!(vj["mode"], MOCK_MODE);
    assert_eq!(vj["crypto"], MOCK_CRYPTO);
    assert!(vj["suite_id"].is_null());
    assert_eq!(vj["banner"], MOCK_BANNER);
    assert!(vj["status"].is_null());
    assert_eq!(vj["summary"]["valid_bundle"], true);
    assert_eq!(vj["summary"]["item_count"], 25);
    assert_eq!(vj["summary"]["schema"], MOCK_SCHEMA);
    assert_eq!(vj["summary"]["mode"], MOCK_MODE);
    assert_eq!(vj["summary"]["banner_verified"], true);

    // Verify exported bundle (human mode)
    let verify_h = run_cli(&["verify-bundle", "--input", bundle_str]);
    assert!(verify_h.status.success());
    let vh_str = String::from_utf8(verify_h.stdout).unwrap();
    assert_eq!(vh_str.lines().next(), Some(MOCK_BANNER));
    assert!(vh_str.contains("valid_bundle: true"));
    assert!(vh_str.contains("item_count: 25"));

    // Verify tampered bundles FAIL CLOSED with nonzero exit
    let original = fs::read_to_string(&bundle_path).unwrap();
    let tampered_cases: &[(&str, String)] = &[
        (
            "mode-real",
            original.replacen("\"mode\": \"MOCK\"", "\"mode\": \"REAL\"", 1),
        ),
        (
            "forged-status-valid",
            original.replacen("\"status\": null", "\"status\": \"VALID\"", 1),
        ),
        (
            "forged-status-continue",
            original.replacen("\"status\": null", "\"status\": \"CONTINUE\"", 1),
        ),
        (
            "missing-banner",
            original.replacen(&format!("\"banner\": \"{MOCK_BANNER}\","), "", 1),
        ),
        (
            "non-null-suite-id",
            original.replacen("\"suite_id\": null", "\"suite_id\": \"suite-a\"", 1),
        ),
        (
            "duplicate-json-key",
            format!(
                "{{\"schema\":\"{MOCK_SCHEMA}\",\"mode\":\"MOCK\",\"mode\":\"MOCK\",\"crypto\":\"none\",\"suite_id\":null,\"banner\":\"{MOCK_BANNER}\"}}"
            ),
        ),
        (
            "trailing-garbage",
            format!("{original}\n{{\"extra\":true}}"),
        ),
    ];

    for (label, content) in tampered_cases {
        let bad_path = work_dir.join(format!("tampered-{label}.json"));
        fs::write(&bad_path, content).unwrap();
        let out = run_cli(&["verify-bundle", "--input", bad_path.to_str().unwrap()]);
        assert!(
            !out.status.success(),
            "tampered bundle `{label}` unexpectedly succeeded"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(stderr.lines().next(), Some(MOCK_BANNER), "{label}");
    }

    // Non-UTF-8 bundle must also fail closed
    let non_utf8_path = work_dir.join("non-utf8.json");
    fs::write(&non_utf8_path, [0xff_u8, 0xfe, 0xfd]).unwrap();
    let non_utf8_out = run_cli(&["verify-bundle", "--input", non_utf8_path.to_str().unwrap()]);
    assert!(!non_utf8_out.status.success());

    // Failing --out to an existing directory must fail nonzero and leave zero .tmp siblings
    let dir_out = run_cli(&["doctor", "--out", work_dir.to_str().unwrap()]);
    assert!(!dir_out.status.success());
    let leftover_after_fail = fs::read_dir(&work_dir)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_str().is_some_and(|n| n.ends_with(".tmp")))
        .count();
    assert_eq!(leftover_after_fail, 0);

    let _ = fs::remove_dir_all(&work_dir);
}

#[test]
fn cli_doctor_reports_mock_posture_zero_ambient_capabilities_and_open_gates() {
    let human = run_cli(&["doctor"]);
    assert!(human.status.success());
    let h_str = String::from_utf8(human.stdout).unwrap();
    assert_eq!(h_str.lines().next(), Some(MOCK_BANNER));
    assert!(h_str.contains("sdk_contract_version: 0.2.0"));
    assert!(h_str.contains("network: false"));
    assert!(h_str.contains("ambient_clock: false"));
    assert!(h_str.contains("ambient_env: false"));
    assert!(h_str.contains("default_persistence: false"));
    assert!(h_str.contains("atomic_explicit_out: true"));
    assert!(h_str.contains("UNLICENSED"));

    let json_out = run_cli(&["doctor", "--json"]);
    assert!(json_out.status.success());
    let v: serde_json::Value =
        serde_json::from_str(&String::from_utf8(json_out.stdout).unwrap()).unwrap();
    assert_eq!(v["schema"], MOCK_SCHEMA);
    assert_eq!(v["mode"], MOCK_MODE);
    assert_eq!(v["crypto"], MOCK_CRYPTO);
    assert!(v["suite_id"].is_null());
    assert_eq!(v["banner"], MOCK_BANNER);
    assert!(v["status"].is_null());
    assert_eq!(v["summary"]["mode"], "MOCK");
    assert_eq!(v["summary"]["crypto"], "none");
    assert_eq!(v["summary"]["sdk_contract_version"], "0.2.0");
    assert_eq!(v["summary"]["capabilities"]["network"], false);
    assert_eq!(v["summary"]["capabilities"]["ambient_clock"], false);
    assert_eq!(v["summary"]["capabilities"]["ambient_env"], false);
    assert_eq!(v["summary"]["capabilities"]["default_persistence"], false);
    assert_eq!(v["summary"]["capabilities"]["atomic_explicit_out"], true);
    let gates = v["summary"]["open_decision_gates"].as_array().unwrap();
    for gate in ["D1", "D2", "D3", "D4", "D5", "UNLICENSED"] {
        assert!(gates.iter().any(|g| g.as_str() == Some(gate)), "{gate}");
    }
    assert!(!v["summary"]["non_goals"].as_array().unwrap().is_empty());
}

#[test]
fn cli_rejects_oversized_input_files_fail_closed_w4_aud_013() {
    let oversized_len = (cipherrep_refapp::DEFAULT_MAX_INPUT_BYTES as usize) + 64;
    let payload = vec![b' '; oversized_len];

    let big_bundle = TempFileGuard::new("oversized-bundle.json");
    fs::write(big_bundle.path(), &payload).unwrap();
    let vb_out = run_cli(&[
        "verify-bundle",
        "--input",
        big_bundle.path().to_str().unwrap(),
    ]);
    assert!(!vb_out.status.success());
    let vb_stderr = String::from_utf8_lossy(&vb_out.stderr);
    assert_eq!(vb_stderr.lines().next(), Some(MOCK_BANNER));
    assert!(
        vb_stderr.contains("exceeds maximum allowed input size"),
        "expected bounded-read size error, got: {vb_stderr}"
    );

    let pipe_out = run_cli(&["pipeline", "--input", big_bundle.path().to_str().unwrap()]);
    assert!(!pipe_out.status.success());
    let pipe_stderr = String::from_utf8_lossy(&pipe_out.stderr);
    assert!(
        pipe_stderr.contains("exceeds maximum allowed input size"),
        "expected bounded-read size error for pipeline, got: {pipe_stderr}"
    );

    let fx_out = run_cli(&["run-fixture", big_bundle.path().to_str().unwrap()]);
    assert!(!fx_out.status.success());
    let fx_stderr = String::from_utf8_lossy(&fx_out.stderr);
    assert!(
        fx_stderr.contains("exceeds maximum allowed input size"),
        "expected bounded-read size error for run-fixture, got: {fx_stderr}"
    );

    let tiny_policy = TempFileGuard::new("tiny-policy.json");
    fs::write(
        tiny_policy.path(),
        r#"{"policy_id":"p","domain_id":"d","audience_id":"a","allowed_suites":["s"],"threshold":50,"minimum_count":1,"max_snapshot_age":10}"#,
    )
    .unwrap();
    let chk_out = run_cli(&[
        "check",
        "--policy",
        tiny_policy.path().to_str().unwrap(),
        "--input",
        big_bundle.path().to_str().unwrap(),
    ]);
    assert!(!chk_out.status.success());
    let chk_stderr = String::from_utf8_lossy(&chk_out.stderr);
    assert!(
        chk_stderr.contains("exceeds maximum allowed input size"),
        "expected bounded-read size error for check, got: {chk_stderr}"
    );

    let div_out = run_cli(&["diversity", "--input", big_bundle.path().to_str().unwrap()]);
    assert!(!div_out.status.success());
    let div_stderr = String::from_utf8_lossy(&div_out.stderr);
    assert!(
        div_stderr.contains("exceeds maximum allowed input size"),
        "expected bounded-read size error for diversity, got: {div_stderr}"
    );
}

#[test]
fn cli_diversity_passing_non_native_rejection_closed_keys_and_bundle_roundtrip() {
    let example_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples-data/diversity.json");
    let out_file = TempFileGuard::new("diversity-out.json");

    // 1. Passing diversity run (--json --out) with redaction & verify-bundle round-trip
    let pass_out = run_cli(&[
        "diversity",
        "--input",
        example_path.to_str().unwrap(),
        "--json",
        "--out",
        out_file.path().to_str().unwrap(),
    ]);
    assert!(
        pass_out.status.success(),
        "diversity pass failed: {}",
        String::from_utf8_lossy(&pass_out.stderr)
    );
    let pass_str = String::from_utf8(pass_out.stdout).unwrap();
    assert_eq!(pass_str, fs::read_to_string(out_file.path()).unwrap());
    for secret in [
        "example-cp-a",
        "example-cp-b",
        "example-cp-c",
        "90",
        "85",
        "80",
        "75",
        "70",
        "65",
    ] {
        assert!(
            !pass_str.contains(secret),
            "raw counterparty_id or rating `{secret}` leaked"
        );
    }
    let pv: serde_json::Value = serde_json::from_str(&pass_str).unwrap();
    assert_eq!(pv["schema"], MOCK_SCHEMA);
    assert_eq!(pv["mode"], MOCK_MODE);
    assert_eq!(pv["crypto"], MOCK_CRYPTO);
    assert!(pv["suite_id"].is_null());
    assert_eq!(pv["banner"], MOCK_BANNER);
    assert_eq!(pv["operation"], "diversity");
    assert_eq!(pv["profile"], "P11-diversity-confidence");
    assert!(pv["status"].is_null());
    assert_eq!(pv["diversity_gate"], "CONTINUE");
    assert_eq!(
        pv["blocking_decisions"],
        serde_json::json!(["D1", "D3", "D4"])
    );
    assert_eq!(
        pv["gate_pending"],
        serde_json::json!([
            "D1-eligible-set-completeness",
            "D3-cryptographic-verification",
            "D4-canonical-wire"
        ])
    );
    assert_eq!(pv["summary"]["contribution_count"], 6);
    assert_eq!(pv["summary"]["unique_counterparties"], 3);
    assert_eq!(pv["summary"]["repeat_counterparties"], 2);
    assert_eq!(pv["summary"]["saturated_depth"], 5);
    assert_eq!(pv["summary"]["total_ratings"], 6);

    // Round-trip through verify-bundle
    let vb = run_cli(&[
        "verify-bundle",
        "--input",
        out_file.path().to_str().unwrap(),
        "--json",
    ]);
    assert!(
        vb.status.success(),
        "verify-bundle rejected diversity --out: {}",
        String::from_utf8_lossy(&vb.stderr)
    );
    let vbv: serde_json::Value = serde_json::from_slice(&vb.stdout).unwrap();
    assert_eq!(vbv["summary"]["valid_bundle"], true);
    assert_eq!(vbv["summary"]["bundle_kind"], "single");
    assert_eq!(vbv["summary"]["item_count"], 1);

    // 2. Non-native provenance fails closed with INVALID / INVALID_ELIGIBILITY and omits diversity_gate
    let ext_fixture = fixtures_dir().join("diversity/div-provenance-external-rejected.json");
    let ext_out = run_cli(&[
        "diversity",
        "--input",
        ext_fixture.to_str().unwrap(),
        "--json",
    ]);
    assert!(
        ext_out.status.success(),
        "diversity external fixture failed: {}",
        String::from_utf8_lossy(&ext_out.stderr)
    );
    let ext_str = String::from_utf8(ext_out.stdout).unwrap();
    for secret in ["cp-1", "cp-2", "cp-3"] {
        assert!(
            !ext_str.contains(secret),
            "counterparty_id `{secret}` leaked on failure"
        );
    }
    let ev: serde_json::Value = serde_json::from_str(&ext_str).unwrap();
    assert_eq!(ev["status"], "INVALID");
    assert_eq!(ev["reason"], "INVALID_ELIGIBILITY");
    assert!(
        ev.get("diversity_gate").is_none(),
        "failing diversity output must omit diversity_gate"
    );

    // 3. Unknown nested key fails closed with nonzero exit
    let bad_nested = TempFileGuard::new("diversity-bad-nested.json");
    fs::write(
        bad_nested.path(),
        r#"{
            "policy": {
                "min_unique_counterparties": 1,
                "repeat_k": 2,
                "min_repeat_counterparties": 0,
                "per_counterparty_cap": 2,
                "min_saturated_depth": 1,
                "min_total_ratings": 1,
                "extra_policy_key": 99
            },
            "contributions": [
                {"counterparty_id": "cp-x", "rating": 90, "provenance": "native"}
            ]
        }"#,
    )
    .unwrap();
    let bad_out = run_cli(&["diversity", "--input", bad_nested.path().to_str().unwrap()]);
    assert!(!bad_out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&bad_out.stderr).lines().next(),
        Some(MOCK_BANNER)
    );
}

// Runs the README's `check`, `pipeline`, and `diversity` examples as written, from the repository root.
#[test]
fn documented_check_and_pipeline_commands_run_as_written() {
    const PREFIX: &str = "cargo run -q -p cipherrep-refapp -- ";
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let readme = fs::read_to_string(root.join("crates/cipherrep-refapp/README.md")).unwrap();
    let help = String::from_utf8(run_cli(&["--help"]).stdout).unwrap();
    let documented: Vec<&str> = readme
        .lines()
        .filter_map(|l| l.strip_prefix(PREFIX))
        .filter(|l| {
            l.starts_with("check ") || l.starts_with("pipeline ") || l.starts_with("diversity ")
        })
        .collect();
    assert_eq!(
        documented,
        [
            "check --policy crates/cipherrep-refapp/examples-data/policy.json --input crates/cipherrep-refapp/examples-data/ratings.json",
            "pipeline --input tests/fixtures/pipeline/pipe-all-gates-pass-continue.json",
            "diversity --input crates/cipherrep-refapp/examples-data/diversity.json",
        ]
    );
    for (command, gate) in documented.iter().zip([
        "arithmetic_gate: PASS",
        "pipeline_gate: CONTINUE",
        "diversity_gate: CONTINUE",
    ]) {
        assert!(
            help.contains(&format!("cipherrep-refapp {command}\n")),
            "--help does not show `{command}`"
        );
        let out = bin()
            .args(command.split_whitespace())
            .current_dir(&root)
            .output()
            .unwrap();
        let stdout = String::from_utf8(out.stdout).unwrap();
        assert!(
            out.status.success(),
            "{command}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(stdout.contains(gate), "{command}: {stdout}");
    }
}

/// A pipe whose reader is already gone, so the first write fails.
fn closed_pipe() -> std::io::PipeWriter {
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    writer
}

#[test]
fn cli_stops_quietly_when_the_reader_closed_the_pipe() {
    let out = bin().arg("doctor").stdout(closed_pipe()).output().unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(String::from_utf8_lossy(&out.stderr), "");

    for (args, code) in [(&["run-scenario"][..], 2), (&["run-fixture", "nope"], 1)] {
        let status = bin().args(args).stderr(closed_pipe()).status().unwrap();
        assert_eq!(status.code(), Some(code), "{args:?}");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn cli_reports_an_unwritable_stdout_as_an_io_error() {
    let full = || {
        fs::OpenOptions::new()
            .write(true)
            .open("/dev/full")
            .unwrap()
    };

    let out = bin().arg("doctor").stdout(full()).output().unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert_eq!(stderr.lines().next(), Some(MOCK_BANNER));
    assert!(
        stderr.contains("error: i/o error: unable to write output"),
        "{stderr}"
    );

    let status = bin().arg("run-scenario").stderr(full()).status().unwrap();
    assert_eq!(status.code(), Some(2));
}

#[cfg(unix)]
#[test]
fn cli_handles_arguments_that_are_not_utf8() {
    use std::ffi::{OsStr, OsString};
    use std::os::unix::ffi::{OsStrExt, OsStringExt};

    let bad = OsStr::from_bytes(b"\xff");
    let usage: &[&[&OsStr]] = &[
        &[bad],
        &["doctor".as_ref(), bad],
        &["run-scenario".as_ref(), bad],
        &["pseudonym-preview".as_ref(), "--domain".as_ref(), bad],
        &["check".as_ref(), "--major".as_ref(), bad],
    ];
    for args in usage {
        let out = bin().args(*args).output().unwrap();
        let stderr = String::from_utf8(out.stderr).unwrap();
        assert_eq!(out.status.code(), Some(2), "{args:?}: {stderr}");
        assert!(stderr.contains("error: usage error:"), "{stderr}");
    }

    // File names are not text on Unix, so path arguments are passed through as given.
    let guard = TempFileGuard::new("non-utf8");
    let mut name = guard.path().as_os_str().to_owned().into_vec();
    name.extend_from_slice(b"-\xff.json");
    let file = TempFileGuard(PathBuf::from(OsString::from_vec(name)));
    let written = bin()
        .args([
            "run-fixture",
            "arithmetic-spec-pass-1800-of-20",
            "--json",
            "--out",
        ])
        .arg(file.path())
        .arg("--fixtures-dir")
        .arg(fixtures_dir())
        .output()
        .unwrap();
    assert!(
        written.status.success(),
        "{}",
        String::from_utf8_lossy(&written.stderr)
    );
    let read = bin()
        .args(["verify-bundle", "--input"])
        .arg(file.path())
        .output()
        .unwrap();
    assert!(
        read.status.success(),
        "{}",
        String::from_utf8_lossy(&read.stderr)
    );

    fs::copy(
        fixtures_dir().join("pipeline/pipe-all-gates-pass-continue.json"),
        file.path(),
    )
    .unwrap();
    let fixture = bin().arg("run-fixture").arg(file.path()).output().unwrap();
    assert!(
        fixture.status.success(),
        "{}",
        String::from_utf8_lossy(&fixture.stderr)
    );
}
