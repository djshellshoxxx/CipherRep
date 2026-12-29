//! Shared vectors (`vectors/cases.tsv` and `vectors/synthetic-records.json`), natively and through
//! the line tool.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::{BTreeMap, BTreeSet};

use cipherrep_dcbor::notation::{format_hex, format_value, parse_hex, parse_keys, parse_value};
use cipherrep_dcbor::{Limits, NotationError, decode, decode_closed_map, encode};

mod common;

const CASES: &str = include_str!("../vectors/cases.tsv");
const SYNTHETIC_RECORDS: &str = include_str!("../vectors/synthetic-records.json");
const VECTOR_FORMAT: &str = "cipherrep.exp.dcbor.vectors.v0";

struct Case {
    op: String,
    id: String,
    limits: String,
    value: String,
    hex: String,
    allowed: String,
    error: String,
    offset: String,
    sha256: String,
}

enum Json {
    Object(BTreeMap<String, Json>),
    Array(Vec<Json>),
    Str(String),
    Uint(u64),
}

impl Json {
    fn as_object(&self) -> &BTreeMap<String, Json> {
        let Json::Object(map) = self else {
            panic!("expected JSON object");
        };
        map
    }

    fn as_array(&self) -> &[Json] {
        let Json::Array(items) = self else {
            panic!("expected JSON array");
        };
        items
    }

    fn as_str(&self) -> &str {
        let Json::Str(text) = self else {
            panic!("expected JSON string");
        };
        text
    }

    fn as_u64(&self) -> u64 {
        let Json::Uint(n) = self else {
            panic!("expected JSON unsigned integer");
        };
        *n
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn new(text: &'a str) -> Self {
        Self {
            bytes: text.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            if matches!(b, b' ' | b'\n' | b'\r' | b'\t') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn next_byte(&mut self) -> u8 {
        let b = self.bytes[self.pos];
        self.pos += 1;
        b
    }

    fn expect(&mut self, expected: u8) {
        self.skip_ws();
        let got = self.next_byte();
        assert_eq!(got, expected, "unexpected byte at offset {}", self.pos - 1);
    }

    fn parse_hex4(&mut self) -> u16 {
        let slice = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4]).unwrap();
        self.pos += 4;
        u16::from_str_radix(slice, 16).unwrap()
    }

    fn parse_string(&mut self) -> String {
        self.expect(b'"');
        let mut out = String::new();
        loop {
            let b = self.next_byte();
            match b {
                b'"' => return out,
                b'\\' => match self.next_byte() {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000c}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let unit = self.parse_hex4();
                        let ch = char::from_u32(u32::from(unit)).unwrap();
                        out.push(ch);
                    }
                    other => panic!("unsupported JSON escape: {other:#x}"),
                },
                0x20..=0x7f => out.push(char::from(b)),
                other => panic!("unexpected byte in ASCII JSON string: {other:#x}"),
            }
        }
    }

    fn parse_uint(&mut self) -> u64 {
        self.skip_ws();
        let start = self.pos;
        while let Some(&b) = self.bytes.get(self.pos) {
            if b.is_ascii_digit() {
                self.pos += 1;
            } else {
                break;
            }
        }
        assert!(self.pos > start, "expected integer at offset {start}");
        let digits = std::str::from_utf8(&self.bytes[start..self.pos]).unwrap();
        digits.parse::<u64>().unwrap()
    }

    fn parse_array(&mut self) -> Vec<Json> {
        self.expect(b'[');
        let mut items = Vec::new();
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b']') {
            self.pos += 1;
            return items;
        }
        loop {
            items.push(self.parse_value());
            self.skip_ws();
            match self.next_byte() {
                b',' => continue,
                b']' => return items,
                other => panic!("expected ',' or ']' in array, got {other:#x}"),
            }
        }
    }

    fn parse_object(&mut self) -> BTreeMap<String, Json> {
        self.expect(b'{');
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b'}') {
            self.pos += 1;
            return map;
        }
        loop {
            let key = self.parse_string();
            self.expect(b':');
            let value = self.parse_value();
            assert!(
                map.insert(key.clone(), value).is_none(),
                "duplicate JSON key {key}"
            );
            self.skip_ws();
            match self.next_byte() {
                b',' => continue,
                b'}' => return map,
                other => panic!("expected ',' or '}}' in object, got {other:#x}"),
            }
        }
    }

    fn parse_value(&mut self) -> Json {
        self.skip_ws();
        match self.bytes[self.pos] {
            b'{' => Json::Object(self.parse_object()),
            b'[' => Json::Array(self.parse_array()),
            b'"' => Json::Str(self.parse_string()),
            b'0'..=b'9' => Json::Uint(self.parse_uint()),
            other => panic!("unexpected JSON byte {other:#x} at offset {}", self.pos),
        }
    }
}

fn tsv_cases() -> Vec<Case> {
    let mut lines = CASES.lines();
    assert_eq!(lines.next(), Some("# cipherrep.exp.dcbor.cases.v0"));
    assert_eq!(
        lines.next(),
        Some("# op\tid\tlimits\tvalue\thex\tallowed\terror\toffset\tsha256")
    );
    lines
        .map(|line| {
            let fields: Vec<&str> = line.split('\t').collect();
            let [op, id, limits, value, hex, allowed, error, offset, sha256] = fields[..] else {
                panic!("expected nine fields: {line}");
            };
            Case {
                op: op.to_owned(),
                id: id.to_owned(),
                limits: limits.to_owned(),
                value: value.to_owned(),
                hex: hex.to_owned(),
                allowed: allowed.to_owned(),
                error: error.to_owned(),
                offset: offset.to_owned(),
                sha256: sha256.to_owned(),
            }
        })
        .collect()
}

fn json_cases(text: &str) -> Vec<Case> {
    let mut parser = JsonParser::new(text);
    let root = parser.parse_value();
    parser.skip_ws();
    assert_eq!(parser.pos, parser.bytes.len(), "trailing bytes in JSON");

    let top = root.as_object();
    let top_keys: Vec<&str> = top.keys().map(String::as_str).collect();
    assert_eq!(top_keys, ["cases", "format", "limits", "status"]);
    assert_eq!(top["format"].as_str(), VECTOR_FORMAT);

    let lim = top["limits"].as_object();
    let lim_keys: Vec<&str> = lim.keys().map(String::as_str).collect();
    assert_eq!(
        lim_keys,
        ["max_depth", "max_input_len", "max_items", "max_string_len"]
    );
    let limits_str = format!(
        "{},{},{},{}",
        lim["max_input_len"].as_u64(),
        lim["max_depth"].as_u64(),
        lim["max_items"].as_u64(),
        lim["max_string_len"].as_u64(),
    );

    let items = top["cases"].as_array();
    assert!(!items.is_empty(), "JSON vector file must not be empty");
    items
        .iter()
        .map(|entry| {
            let obj = entry.as_object();
            let id = obj["id"].as_str().to_owned();
            let op = obj["op"].as_str().to_owned();
            let _source = obj["source"].as_str();
            let mut expected: BTreeSet<&str> = ["id", "source", "op"].into_iter().collect();
            match op.as_str() {
                "roundtrip" => expected.extend(["value", "hex", "sha256"]),
                "encode" => expected.extend(["value", "hex"]),
                "decode-error" => expected.extend(["hex", "error", "offset", "rfc_class"]),
                "encode-error" => expected.extend(["value", "error"]),
                "closed-map" => {
                    expected.extend(["allowed", "hex"]);
                    if obj.contains_key("error") || obj.contains_key("offset") {
                        expected.extend(["error", "offset"]);
                    }
                }
                other => panic!("unknown op {other} in {id}"),
            }
            let actual: BTreeSet<&str> = obj
                .keys()
                .map(String::as_str)
                .filter(|&k| k != "diag")
                .collect();
            assert_eq!(actual, expected, "unexpected members in {id}");

            let get_str = |key: &str| {
                obj.get(key)
                    .map_or_else(|| "-".to_owned(), |v| v.as_str().to_owned())
            };
            let offset = obj
                .get("offset")
                .map_or_else(|| "-".to_owned(), |v| v.as_u64().to_string());

            Case {
                op,
                id,
                limits: limits_str.clone(),
                value: get_str("value"),
                hex: get_str("hex"),
                allowed: get_str("allowed"),
                error: get_str("error"),
                offset,
                sha256: get_str("sha256"),
            }
        })
        .collect()
}

fn cases() -> Vec<Case> {
    let mut all = tsv_cases();
    let synthetic = json_cases(SYNTHETIC_RECORDS);
    assert!(
        synthetic.iter().any(|c| c.id == "exp-seed-1/Authorization"),
        "synthetic-records.json cases missing"
    );
    all.extend(synthetic);
    let mut ids = BTreeSet::new();
    for case in &all {
        assert!(
            ids.insert(case.id.as_str()),
            "duplicate vector case id: {}",
            case.id
        );
    }
    all
}

fn numbers(limits: &str) -> [usize; 4] {
    let numbers: Vec<usize> = limits.split(',').map(|n| n.parse().unwrap()).collect();
    numbers.try_into().unwrap()
}

fn limits(case: &Case) -> Limits {
    let [input_len, depth, items, string_len] = numbers(&case.limits);
    Limits::new(input_len, depth, items, string_len).unwrap()
}

/// `value` read from the notation and encoded, or the error code.
fn encode_text(value: &str, limits: &Limits) -> Result<String, &'static str> {
    let value = parse_value(value).map_err(|error: NotationError| error.code().unwrap())?;
    encode(&value, limits)
        .map(|bytes| format_hex(&bytes))
        .map_err(|error| error.code())
}

#[test]
fn library_matches_every_vector() {
    let all = cases();
    let mut seen: BTreeMap<String, usize> = BTreeMap::new();
    let mut synthetic_seen = 0usize;
    for case in &all {
        let limits = limits(case);
        let id = case.id.as_str();
        *seen.entry(case.op.clone()).or_insert(0) += 1;
        if id.starts_with("exp-seed-") || id.starts_with("exp-text/") {
            synthetic_seen += 1;
        }
        match case.op.as_str() {
            "roundtrip" => {
                let value = decode(&parse_hex(&case.hex).unwrap(), &limits).expect(id);
                assert_eq!(format_value(&value), case.value, "{id}");
                assert_eq!(value, parse_value(&case.value).unwrap(), "{id}");
                assert_eq!(
                    encode_text(&case.value, &limits).as_deref(),
                    Ok(case.hex.as_str()),
                    "{id}"
                );
                // Not recomputed: the standard library has no SHA-256.
                assert_eq!(case.sha256.len(), 64, "{id}");
            }
            "encode" => assert_eq!(
                encode_text(&case.value, &limits).as_deref(),
                Ok(case.hex.as_str()),
                "{id}"
            ),
            "encode-error" => {
                assert_eq!(
                    encode_text(&case.value, &limits),
                    Err(case.error.as_str()),
                    "{id}"
                );
            }
            "decode-error" => {
                let error = decode(&parse_hex(&case.hex).unwrap(), &limits).expect_err(id);
                assert_eq!(error.kind.code(), case.error, "{id}");
                assert_eq!(error.offset.to_string(), case.offset, "{id}");
            }
            "closed-map" => {
                let allowed = parse_keys(&case.allowed).unwrap();
                match decode_closed_map(&parse_hex(&case.hex).unwrap(), &limits, &allowed) {
                    Ok(_) => assert_eq!(
                        (case.error.as_str(), case.offset.as_str()),
                        ("-", "-"),
                        "{id}"
                    ),
                    Err(error) => {
                        assert_eq!(error.kind.code(), case.error, "{id}");
                        assert_eq!(error.offset.to_string(), case.offset, "{id}");
                    }
                }
            }
            op => panic!("unknown op {op} in {id}"),
        }
    }
    assert!(
        synthetic_seen >= 200,
        "expected synthetic-records.json cases, saw {synthetic_seen}"
    );
    let ops: Vec<String> = seen.into_keys().collect();
    assert_eq!(
        ops,
        [
            "closed-map",
            "decode-error",
            "encode",
            "encode-error",
            "roundtrip"
        ]
    );
}

#[test]
fn tool_matches_every_vector() {
    // One process per set of limits, since the limits are flags.
    let all = cases();
    let mut batches: BTreeMap<String, (String, String)> = BTreeMap::new();
    for case in &all {
        let (requests, replies) = batches.entry(case.limits.clone()).or_default();
        let mut add = |request: String, reply: String| {
            requests.push_str(&request);
            requests.push('\n');
            replies.push_str(&reply);
            replies.push('\n');
        };
        let value = case.value.as_str();
        let hex = case.hex.as_str();
        let allowed = case.allowed.as_str();
        let error = case.error.as_str();
        let offset = case.offset.as_str();
        match case.op.as_str() {
            "roundtrip" => {
                add(format!("D\t{hex}"), format!("OK\t{value}\t{hex}"));
                add(format!("E\t{value}"), format!("OK\t{hex}"));
            }
            "encode" => add(format!("E\t{value}"), format!("OK\t{hex}")),
            "encode-error" => add(format!("E\t{value}"), format!("ERR\t{error}\t-")),
            "decode-error" => add(format!("D\t{hex}"), format!("ERR\t{error}\t{offset}")),
            "closed-map" if error == "-" => add(format!("K\t{allowed}\t{hex}"), "OK".to_owned()),
            "closed-map" => add(
                format!("K\t{allowed}\t{hex}"),
                format!("ERR\t{error}\t{offset}"),
            ),
            op => panic!("unknown op {op}"),
        }
    }
    assert!(batches.len() >= 2);
    for (limits, (requests, replies)) in batches {
        let output = common::run_tool(&common::flags(numbers(&limits)), requests.as_bytes());
        assert_eq!(output.status.code(), Some(0), "{limits}");
        assert_eq!(String::from_utf8(output.stdout).unwrap(), replies);
    }
}

#[test]
fn lock_file_holds_this_package_only() {
    let lock = include_str!("../Cargo.lock");
    assert_eq!(lock.matches("[[package]]").count(), 1);
}
