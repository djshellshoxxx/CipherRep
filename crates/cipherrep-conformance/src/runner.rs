//! Fixture discovery, profile dispatch and comparison for the Rust conformance run.
//!
//! Fail closed: unknown profiles, kind mismatches, malformed fixtures and empty
//! selections are findings. The R0 evaluator performs encoding checks and then
//! calls the reputation domain crate.
use std::collections::BTreeMap;
use std::fmt::{self, Write as _};
use std::fs;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use cipherrep_types::{Outcome, Reason, Status};
use serde::de::{self, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};

use crate::json::{Json, parse_strict};
use crate::profiles;

/// Profile name for the R0 arithmetic profile.
pub const R0_PROFILE: &str = "R0-arithmetic";
/// Required `kind` value for R0 fixtures.
pub const R0_KIND: &str = "arithmetic-mock";
/// Profile name for the P06 version-gate profile.
pub const P06_PROFILE: &str = "P06-version-gate";
/// Profile name for the P02 policy-binding profile.
pub const P02_POLICY_PROFILE: &str = "P02-policy-binding";
/// Profile name for the P02 freshness profile.
pub const P02_FRESHNESS_PROFILE: &str = "P02-freshness";
/// Profile name for the P05 lifecycle profile.
pub const P05_PROFILE: &str = "P05-lifecycle";
/// Profile name for the P10 end-to-end noncryptographic verification pipeline profile.
pub const P10_PIPELINE_PROFILE: &str = "P10-pipeline";
/// Profile name for the CR-COM-001 message expiry and evidence retention profile.
pub const CR_COM_RETENTION_PROFILE: &str = "CR-COM-retention";
/// Profile name for the P11 relationship-diversity and native-issuance confidence profile.
pub const P11_DIVERSITY_PROFILE: &str = "P11-diversity-confidence";
/// Profile name for the P13 noncryptographic claim-scope integrity profile (PROVISIONAL).
pub const P13_CLAIM_SCOPE_PROFILE: &str = "P13-claim-scope";
/// All profiles this runner can evaluate. Any other profile is an unknown or mistyped
/// profile and is always a finding (fail closed).
pub const KNOWN_PROFILES: &[&str] = &[
    R0_PROFILE,
    P06_PROFILE,
    P02_POLICY_PROFILE,
    P02_FRESHNESS_PROFILE,
    P05_PROFILE,
    P10_PIPELINE_PROFILE,
    CR_COM_RETENTION_PROFILE,
    P11_DIVERSITY_PROFILE,
    P13_CLAIM_SCOPE_PROFILE,
];

/// Required fixture `kind` for a profile this runner evaluates.
fn expected_kind(profile: &str) -> Option<&'static str> {
    match profile {
        R0_PROFILE => Some(R0_KIND),
        P06_PROFILE => Some("version-gate-mock"),
        P02_POLICY_PROFILE => Some("policy-binding-mock"),
        P02_FRESHNESS_PROFILE => Some("freshness-mock"),
        P05_PROFILE => Some("lifecycle-mock"),
        P10_PIPELINE_PROFILE => Some("pipeline-mock"),
        CR_COM_RETENTION_PROFILE => Some("retention-mock"),
        P11_DIVERSITY_PROFILE => Some("diversity-mock"),
        P13_CLAIM_SCOPE_PROFILE => Some("claim-scope-mock"),
        _ => None,
    }
}

/// Reason-to-status mapping stated by `spec/verifier-outcomes.md` and `tests/README.md`.
fn required_status_for_reason(reason: Reason) -> Option<Status> {
    match reason {
        Reason::UnsupportedVersion
        | Reason::UnsupportedCriticalField
        | Reason::UnsupportedSuite => Some(Status::Unsupported),
        Reason::ExpiredPresentation | Reason::StaleSnapshot => Some(Status::Stale),
        Reason::AudienceMismatch
        | Reason::PolicyMismatch
        | Reason::InvalidEncoding
        | Reason::InvalidEligibility
        | Reason::InvalidTransition
        | Reason::NotYetValid
        | Reason::ReplayedChallenge => Some(Status::Invalid),
        _ => None,
    }
}

/// Options for a conformance run.
#[derive(Debug, Clone, Default)]
pub struct RunOptions {
    /// Restrict to fixtures whose `profile` is in this list. `None` selects all.
    pub profiles: Option<Vec<String>>,
}

/// Observed (status, reason, final_state) triple.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    /// Primary status.
    pub status: Status,
    /// Reason, if any.
    pub reason: Option<Reason>,
    /// Final lifecycle state, if any (only for an accepted P05 sequence).
    pub final_state: Option<String>,
}

/// Result for one selected fixture.
#[derive(Debug, Clone)]
pub struct FixtureResult {
    /// Path relative to the fixtures root.
    pub rel: String,
    /// `fixture_id` if the document carried one.
    pub fixture_id: Option<String>,
    /// Evaluator verdict, if one could be produced.
    pub verdict: Option<Verdict>,
    /// Findings for this fixture.
    pub findings: Vec<String>,
}

/// Outcome of a full run.
#[derive(Debug, Clone, Default)]
pub struct Report {
    results: Vec<FixtureResult>,
    extra: Vec<String>,
}

impl Report {
    /// Number of selected fixtures.
    #[must_use]
    pub fn checked(&self) -> usize {
        self.results.len()
    }

    /// Per-fixture results in path order.
    #[must_use]
    pub fn results(&self) -> &[FixtureResult] {
        &self.results
    }

    /// All findings as `rel: message` lines, plus run-level findings.
    #[must_use]
    pub fn findings(&self) -> Vec<String> {
        let mut out = Vec::new();
        for r in &self.results {
            for f in &r.findings {
                out.push(format!("{}: {f}", r.rel));
            }
        }
        out.extend(self.extra.iter().cloned());
        out
    }
}

/// Errors that abort a run (exit status 2 in the CLI).
#[derive(Debug)]
#[non_exhaustive]
pub enum RunError {
    /// The fixtures root is not a directory.
    NotADirectory(String),
    /// A directory or file could not be read.
    Io {
        /// Path that failed.
        path: String,
        /// Underlying error text.
        message: String,
    },
}

impl fmt::Display for RunError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotADirectory(p) => write!(f, "not a directory: {p}"),
            Self::Io { path, message } => write!(f, "io error at {path}: {message}"),
        }
    }
}

impl std::error::Error for RunError {}

/// Render a verdict as `(STATUS,REASON,FINAL)` with `-` for absent parts.
#[must_use]
pub fn render(v: &Verdict) -> String {
    format!(
        "({},{},{})",
        v.status,
        v.reason.map_or("-", Reason::as_str),
        v.final_state.as_deref().unwrap_or("-")
    )
}

enum SpecLookup {
    Checked(Option<usize>),
    NoSpecDir,
}

struct RunContext {
    spec_dir: Option<PathBuf>,
    spec_lines: BTreeMap<String, Option<usize>>,
    seen_ids: BTreeMap<String, String>,
    dedupe: BTreeMap<(String, String, String), String>,
}

impl RunContext {
    fn new(fixtures_dir: &Path) -> Self {
        Self {
            spec_dir: find_spec_dir(fixtures_dir),
            spec_lines: BTreeMap::new(),
            seen_ids: BTreeMap::new(),
            dedupe: BTreeMap::new(),
        }
    }

    fn spec_line_count(&mut self, file: &str) -> SpecLookup {
        let Some(spec_dir) = &self.spec_dir else {
            return SpecLookup::NoSpecDir;
        };
        if let Some(&cached) = self.spec_lines.get(file) {
            return SpecLookup::Checked(cached);
        }
        let path = spec_dir.join(file);
        let count = if path.is_file() {
            fs::read_to_string(&path)
                .ok()
                .map(|text| text.lines().count())
        } else {
            None
        };
        self.spec_lines.insert(file.to_owned(), count);
        SpecLookup::Checked(count)
    }
}

fn find_spec_dir(fixtures_dir: &Path) -> Option<PathBuf> {
    let probe = |start: &Path| -> Option<PathBuf> {
        let abs = fs::canonicalize(start).unwrap_or_else(|_| start.to_path_buf());
        for anc in abs.ancestors().take(4) {
            let cand = anc.join("spec");
            if cand.is_dir() {
                return Some(cand);
            }
        }
        None
    };
    probe(fixtures_dir).or_else(|| std::env::current_dir().ok().and_then(|cwd| probe(&cwd)))
}

fn parse_spec_ref(s: &str) -> Option<(&str, usize, usize)> {
    let rest = s.strip_prefix("spec/")?;
    let (file, range) = rest.split_once(':')?;
    let stem = file.strip_suffix(".md")?;
    if stem.is_empty()
        || !stem
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return None;
    }
    let (start_s, end_s) = match range.split_once('-') {
        Some((a, b)) => (a, b),
        None => (range, range),
    };
    if start_s.is_empty()
        || end_s.is_empty()
        || !start_s.bytes().all(|b| b.is_ascii_digit())
        || !end_s.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let start = start_s.parse::<usize>().ok()?;
    let end = end_s.parse::<usize>().ok()?;
    Some((file, start, end))
}

fn push_json_str(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn write_canonical_json(value: &Json, out: &mut String) {
    match value {
        Json::Null => out.push_str("null"),
        Json::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Json::Int(n) => {
            let _ = write!(out, "{n}");
        }
        Json::UnsafeInt => out.push_str("__unsafe_int__"),
        Json::Float(f) => {
            let _ = write!(out, "__float_{:016x}__", f.to_bits());
        }
        Json::Str(s) => push_json_str(s, out),
        Json::Array(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_canonical_json(item, out);
            }
            out.push(']');
        }
        Json::Object(members) => {
            let mut sorted: Vec<(&str, &Json)> =
                members.iter().map(|(k, v)| (k.as_str(), v)).collect();
            sorted.sort_by_key(|(k, _)| *k);
            out.push('{');
            for (idx, (k, v)) in sorted.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                push_json_str(k, out);
                out.push(':');
                write_canonical_json(v, out);
            }
            out.push('}');
        }
    }
}

fn canonical_json(value: &Json) -> String {
    let mut out = String::new();
    write_canonical_json(value, &mut out);
    out
}

fn contains_unsafe_int(value: &Json) -> bool {
    match value {
        Json::UnsafeInt => true,
        Json::Array(items) => items.iter().any(contains_unsafe_int),
        Json::Object(members) => members.iter().any(|(_, v)| contains_unsafe_int(v)),
        _ => false,
    }
}

enum CanonVal {
    Null,
    Bool(bool),
    Int(i128),
    Float(u64),
    Str(String),
    Array(Vec<CanonVal>),
    Object(BTreeMap<String, CanonVal>),
}

impl CanonVal {
    fn write_to(&self, out: &mut String) {
        match self {
            Self::Null => out.push_str("null"),
            Self::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            Self::Int(n) => {
                let _ = write!(out, "{n}");
            }
            Self::Float(bits) => {
                let _ = write!(out, "__float_{bits:016x}__");
            }
            Self::Str(s) => push_json_str(s, out),
            Self::Array(items) => {
                out.push('[');
                for (idx, item) in items.iter().enumerate() {
                    if idx > 0 {
                        out.push(',');
                    }
                    item.write_to(out);
                }
                out.push(']');
            }
            Self::Object(members) => {
                out.push('{');
                for (idx, (k, v)) in members.iter().enumerate() {
                    if idx > 0 {
                        out.push(',');
                    }
                    push_json_str(k, out);
                    out.push(':');
                    v.write_to(out);
                }
                out.push('}');
            }
        }
    }
}

struct CanonVisitor;

impl<'de> Visitor<'de> for CanonVisitor {
    type Value = CanonVal;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a canonical JSON value")
    }

    fn visit_bool<E: de::Error>(self, v: bool) -> Result<CanonVal, E> {
        Ok(CanonVal::Bool(v))
    }

    fn visit_i64<E: de::Error>(self, v: i64) -> Result<CanonVal, E> {
        Ok(CanonVal::Int(i128::from(v)))
    }

    fn visit_u64<E: de::Error>(self, v: u64) -> Result<CanonVal, E> {
        Ok(CanonVal::Int(i128::from(v)))
    }

    fn visit_f64<E: de::Error>(self, v: f64) -> Result<CanonVal, E> {
        Ok(CanonVal::Float(v.to_bits()))
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<CanonVal, E> {
        Ok(CanonVal::Str(v.to_owned()))
    }

    fn visit_string<E: de::Error>(self, v: String) -> Result<CanonVal, E> {
        Ok(CanonVal::Str(v))
    }

    fn visit_unit<E: de::Error>(self) -> Result<CanonVal, E> {
        Ok(CanonVal::Null)
    }

    fn visit_none<E: de::Error>(self) -> Result<CanonVal, E> {
        Ok(CanonVal::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<CanonVal, A::Error> {
        let mut items = Vec::new();
        while let Some(item) = seq.next_element::<CanonVal>()? {
            items.push(item);
        }
        Ok(CanonVal::Array(items))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<CanonVal, A::Error> {
        let mut members = BTreeMap::new();
        while let Some((k, v)) = map.next_entry::<String, CanonVal>()? {
            members.insert(k, v);
        }
        Ok(CanonVal::Object(members))
    }
}

impl<'de> Deserialize<'de> for CanonVal {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(CanonVisitor)
    }
}

fn canonical_pair_preserving_unsafe(text: &str) -> Option<(String, String)> {
    let CanonVal::Object(members) = serde_json::from_str::<CanonVal>(text).ok()? else {
        return None;
    };
    let inp = members.get("input")?;
    let exp = members.get("expected")?;
    let mut inp_s = String::new();
    inp.write_to(&mut inp_s);
    let mut exp_s = String::new();
    exp.write_to(&mut exp_s);
    Some((inp_s, exp_s))
}

/// Run every `*.json` fixture under `dir` except the root fixture schema.
///
/// # Errors
/// Returns [`RunError`] if `dir` is not a directory or a directory or file cannot be read.
pub fn run(dir: &Path, opts: &RunOptions) -> Result<Report, RunError> {
    if !dir.is_dir() {
        return Err(RunError::NotADirectory(dir.display().to_string()));
    }
    let mut files = Vec::new();
    collect(dir, dir, &mut files)?;
    files.sort();

    let mut report = Report::default();
    if let Some(list) = &opts.profiles {
        for p in list {
            if !KNOWN_PROFILES.contains(&p.as_str()) {
                report
                    .extra
                    .push(format!("--profiles: unknown profile {p:?} (fail closed)"));
            }
        }
    }
    let mut ctx = RunContext::new(dir);
    for (rel, path) in files {
        let bytes = fs::read(&path).map_err(|e| io_err(&path, &e))?;
        if let Some(result) = check_bytes(&rel, &bytes, opts.profiles.as_deref(), &mut ctx) {
            report.results.push(result);
        }
    }
    if report.results.is_empty() {
        report
            .extra
            .push("no fixtures selected (fail closed)".to_owned());
    }
    Ok(report)
}

fn io_err(path: &Path, e: &std::io::Error) -> RunError {
    RunError::Io {
        path: path.display().to_string(),
        message: e.to_string(),
    }
}

fn collect(root: &Path, dir: &Path, out: &mut Vec<(String, PathBuf)>) -> Result<(), RunError> {
    let entries = fs::read_dir(dir).map_err(|e| io_err(dir, &e))?;
    for entry in entries {
        let entry = entry.map_err(|e| io_err(dir, &e))?;
        let path = entry.path();
        let file_type = entry.file_type().map_err(|e| io_err(&path, &e))?;
        if file_type.is_dir() {
            collect(root, &path, out)?;
        } else if file_type.is_file() && path.extension().and_then(|e| e.to_str()) == Some("json") {
            // Match the Node and Python runners even for relocated fixture trees.
            if path.strip_prefix(root).ok() == Some(Path::new("schema/fixture-v0.1.schema.json")) {
                continue;
            }
            let rel = path
                .strip_prefix(root)
                .map_or_else(|_| path.display().to_string(), |p| p.display().to_string());
            out.push((rel, path));
        }
    }
    Ok(())
}

fn str_field(doc: &Json, key: &str) -> Option<String> {
    match doc.get(key) {
        Some(Json::Str(s)) => Some(s.clone()),
        _ => None,
    }
}

fn check_provenance(doc: &Json, ctx: &mut RunContext, findings: &mut Vec<String>) {
    let fixture_version = match doc.get("fixture_version") {
        Some(Json::Str(v)) if v == "0.1" || v == "0.2" => Some(v.as_str()),
        Some(Json::Str(v)) => {
            findings.push(format!("unsupported fixture_version {v:?}"));
            None
        }
        Some(_) => {
            findings.push("fixture_version is not a string".to_owned());
            None
        }
        None => {
            findings.push("missing fixture_version".to_owned());
            None
        }
    };
    match doc.get("spec_ref") {
        None => {
            if fixture_version == Some("0.2") {
                findings.push("fixture_version 0.2 requires spec_ref".to_owned());
            }
        }
        Some(Json::Str(spec_ref)) => match parse_spec_ref(spec_ref) {
            None => findings.push(format!("malformed spec_ref {spec_ref:?}")),
            Some((file, start, end)) => match ctx.spec_line_count(file) {
                SpecLookup::NoSpecDir => findings.push(format!(
                    "spec_ref {spec_ref:?} cannot be verified: spec directory not found"
                )),
                SpecLookup::Checked(Some(lines)) if start >= 1 && start <= end && end <= lines => {}
                SpecLookup::Checked(_) => findings.push(format!(
                    "spec_ref {spec_ref:?} does not name an existing line range"
                )),
            },
        },
        Some(_) => findings.push("spec_ref is not a string".to_owned()),
    }
}

fn check_expected_rules(profile: &str, expected: &Verdict, findings: &mut Vec<String>) {
    if matches!(expected.status, Status::Valid | Status::Continue)
        && let Some(r) = expected.reason
    {
        findings.push(format!("{} must not carry a reason ({r})", expected.status));
    }
    if let Some(r) = expected.reason
        && let Some(req) = required_status_for_reason(r)
        && req != expected.status
    {
        findings.push(format!(
            "reason {r} requires status {req}, not {}",
            expected.status
        ));
    }
    if expected.status == Status::Continue && profile == R0_PROFILE {
        findings.push("CONTINUE only allowed for gate-style mock fixtures".to_owned());
    }
    if expected.status == Status::Valid && profile != R0_PROFILE {
        findings.push(format!(
            "{profile} must never expect VALID (noncryptographic gate profiles use CONTINUE)"
        ));
    }
}

/// Returns `None` when the fixture is outside the profile filter.
fn check_bytes(
    rel: &str,
    bytes: &[u8],
    filter: Option<&[String]>,
    ctx: &mut RunContext,
) -> Option<FixtureResult> {
    let mut result = FixtureResult {
        rel: rel.to_owned(),
        fixture_id: None,
        verdict: None,
        findings: Vec::new(),
    };
    // Bad bytes are a per-file finding, even under a profile filter. Only
    // filesystem errors should abort the entire run.
    let Ok(text) = std::str::from_utf8(bytes) else {
        result
            .findings
            .push("strict parse failed: invalid UTF-8".to_owned());
        return Some(result);
    };
    let doc = match parse_strict(text) {
        Ok(d) => d,
        Err(e) => {
            result.findings.push(format!("strict parse failed: {e}"));
            return Some(result);
        }
    };
    if !matches!(doc, Json::Object(_)) {
        result
            .findings
            .push("top-level value is not an object".to_owned());
        return Some(result);
    }
    let profile = str_field(&doc, "profile");
    // Fail closed before the selection filter: a profile this suite does not know
    // (e.g. a typo such as "R0-arithmetik") is a finding even when --profiles would
    // otherwise skip it.
    if let Some(p) = &profile
        && !KNOWN_PROFILES.contains(&p.as_str())
    {
        result.fixture_id = str_field(&doc, "fixture_id");
        result
            .findings
            .push(format!("unknown profile {p:?} (fail closed)"));
        return Some(result);
    }
    if let (Some(list), Some(p)) = (filter, &profile)
        && !list.iter().any(|x| x == p)
    {
        return None;
    }
    result.fixture_id = str_field(&doc, "fixture_id");
    match result.fixture_id.as_deref() {
        None | Some("") => result.findings.push("missing fixture_id".to_owned()),
        Some(fid) => {
            let stem = Path::new(rel).file_stem().and_then(|s| s.to_str());
            if stem != Some(fid) {
                result
                    .findings
                    .push(format!("fixture_id {fid:?} does not match file name"));
            }
            if let Some(prev) = ctx.seen_ids.get(fid) {
                result
                    .findings
                    .push(format!("duplicate fixture_id {fid:?} (also {prev})"));
            } else {
                ctx.seen_ids.insert(fid.to_owned(), rel.to_owned());
            }
        }
    }
    check_provenance(&doc, ctx, &mut result.findings);
    let Some(profile) = profile else {
        result.findings.push("missing profile".to_owned());
        return Some(result);
    };
    if !KNOWN_PROFILES.contains(&profile.as_str()) {
        result.findings.push(format!(
            "profile {profile:?} has no evaluator in this runner (fail closed)"
        ));
        return Some(result);
    }
    let kind = str_field(&doc, "kind");
    if kind.as_deref() != expected_kind(&profile) {
        result
            .findings
            .push(format!("kind {kind:?} does not match profile {profile}"));
    }
    let expected = match parse_expected(doc.get("expected")) {
        Ok(v) => v,
        Err(msg) => {
            result.findings.push(msg);
            return Some(result);
        }
    };
    check_expected_rules(&profile, &expected, &mut result.findings);
    let verdict = evaluate_profile(&profile, doc.get("input"));
    if verdict != expected {
        result.findings.push(format!(
            "rust gave {}, fixture expects {}",
            render(&verdict),
            render(&expected)
        ));
    }
    if let (Some(inp), Some(exp)) = (doc.get("input"), doc.get("expected")) {
        let pair = if contains_unsafe_int(inp) || contains_unsafe_int(exp) {
            canonical_pair_preserving_unsafe(text)
        } else {
            Some((canonical_json(inp), canonical_json(exp)))
        };
        if let Some((canon_inp, canon_exp)) = pair {
            let dup_key = (profile, canon_inp, canon_exp);
            if let Some(prev) = ctx.dedupe.get(&dup_key) {
                result.findings.push(format!(
                    "duplicates {prev} (same profile, input and expected)"
                ));
            } else {
                ctx.dedupe.insert(dup_key, rel.to_owned());
            }
        }
    }
    result.verdict = Some(verdict);
    Some(result)
}

fn parse_expected(doc: Option<&Json>) -> Result<Verdict, String> {
    let Some(exp @ Json::Object(_)) = doc else {
        return Err("missing expected object".to_owned());
    };
    let status = match str_field(exp, "status") {
        Some(s) => Status::from_str(&s).map_err(|e| format!("expected.status: {e}"))?,
        None => return Err("expected.status missing or not a string".to_owned()),
    };
    let reason = match exp.get("reason") {
        None | Some(Json::Null) => None,
        Some(Json::Str(s)) => {
            Some(Reason::from_str(s).map_err(|e| format!("expected.reason: {e}"))?)
        }
        Some(_) => return Err("expected.reason is not a string".to_owned()),
    };
    let final_state = match exp.get("final_state") {
        None | Some(Json::Null) => None,
        Some(Json::Str(s)) => Some(s.clone()),
        Some(_) => return Err("expected.final_state is not a string".to_owned()),
    };
    Ok(Verdict {
        status,
        reason,
        final_state,
    })
}

/// Dispatch to the profile adapter. Any decoding failure is `INVALID/INVALID_ENCODING`.
fn evaluate_profile(profile: &str, input: Option<&Json>) -> Verdict {
    let decided = match profile {
        P05_PROFILE => profiles::p05_lifecycle(input),
        R0_PROFILE => profiles::r0_arithmetic(input).map(|o| (o, None)),
        P06_PROFILE => profiles::p06_version_gate(input).map(|o| (o, None)),
        P02_POLICY_PROFILE => profiles::p02_policy_binding(input).map(|o| (o, None)),
        P02_FRESHNESS_PROFILE => profiles::p02_freshness(input).map(|o| (o, None)),
        P10_PIPELINE_PROFILE => profiles::p10_pipeline(input).map(|o| (o, None)),
        CR_COM_RETENTION_PROFILE => profiles::cr_com_retention(input),
        P11_DIVERSITY_PROFILE => profiles::p11_diversity_confidence(input).map(|o| (o, None)),
        P13_CLAIM_SCOPE_PROFILE => profiles::p13_claim_scope(input).map(|o| (o, None)),
        _ => None,
    };
    let (outcome, final_state) =
        decided.unwrap_or((Outcome::invalid(Reason::InvalidEncoding), None));
    Verdict {
        status: outcome.status,
        reason: outcome.reason,
        final_state: final_state.map(str::to_owned),
    }
}

impl fmt::Display for Verdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&render(self))
    }
}
