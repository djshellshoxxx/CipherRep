//! Shared vectors (`vectors/cases.tsv`), natively and through the line tool.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::BTreeMap;

use cipherrep_dcbor::notation::{format_hex, format_value, parse_hex, parse_keys, parse_value};
use cipherrep_dcbor::{Limits, NotationError, decode, decode_closed_map, encode};

mod common;

const CASES: &str = include_str!("../vectors/cases.tsv");

struct Case<'a> {
    op: &'a str,
    id: &'a str,
    limits: &'a str,
    value: &'a str,
    hex: &'a str,
    allowed: &'a str,
    error: &'a str,
    offset: &'a str,
    sha256: &'a str,
}

fn cases() -> Vec<Case<'static>> {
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
                op,
                id,
                limits,
                value,
                hex,
                allowed,
                error,
                offset,
                sha256,
            }
        })
        .collect()
}

fn numbers(limits: &str) -> [usize; 4] {
    let numbers: Vec<usize> = limits.split(',').map(|n| n.parse().unwrap()).collect();
    numbers.try_into().unwrap()
}

fn limits(case: &Case<'_>) -> Limits {
    let [input_len, depth, items, string_len] = numbers(case.limits);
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
    let mut seen = BTreeMap::new();
    for case in cases() {
        let limits = limits(&case);
        let id = case.id;
        *seen.entry(case.op).or_insert(0) += 1;
        match case.op {
            "roundtrip" => {
                let value = decode(&parse_hex(case.hex).unwrap(), &limits).expect(id);
                assert_eq!(format_value(&value), case.value, "{id}");
                assert_eq!(value, parse_value(case.value).unwrap(), "{id}");
                assert_eq!(
                    encode_text(case.value, &limits).as_deref(),
                    Ok(case.hex),
                    "{id}"
                );
                // Not recomputed: the standard library has no SHA-256.
                assert_eq!(case.sha256.len(), 64, "{id}");
            }
            "encode" => assert_eq!(
                encode_text(case.value, &limits).as_deref(),
                Ok(case.hex),
                "{id}"
            ),
            "encode-error" => {
                assert_eq!(encode_text(case.value, &limits), Err(case.error), "{id}");
            }
            "decode-error" => {
                let error = decode(&parse_hex(case.hex).unwrap(), &limits).expect_err(id);
                assert_eq!(error.kind.code(), case.error, "{id}");
                assert_eq!(error.offset.to_string(), case.offset, "{id}");
            }
            "closed-map" => {
                let allowed = parse_keys(case.allowed).unwrap();
                match decode_closed_map(&parse_hex(case.hex).unwrap(), &limits, &allowed) {
                    Ok(_) => assert_eq!((case.error, case.offset), ("-", "-"), "{id}"),
                    Err(error) => {
                        assert_eq!(error.kind.code(), case.error, "{id}");
                        assert_eq!(error.offset.to_string(), case.offset, "{id}");
                    }
                }
            }
            op => panic!("unknown op {op} in {id}"),
        }
    }
    let ops: Vec<&str> = seen.into_keys().collect();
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
    let mut batches: BTreeMap<&str, (String, String)> = BTreeMap::new();
    for case in cases() {
        let (requests, replies) = batches.entry(case.limits).or_default();
        let mut add = |request: String, reply: String| {
            requests.push_str(&request);
            requests.push('\n');
            replies.push_str(&reply);
            replies.push('\n');
        };
        let Case {
            value,
            hex,
            allowed,
            error,
            offset,
            ..
        } = case;
        match case.op {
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
        let output = common::run_tool(&common::flags(numbers(limits)), requests.as_bytes());
        assert_eq!(output.status.code(), Some(0), "{limits}");
        assert_eq!(String::from_utf8(output.stdout).unwrap(), replies);
    }
}

#[test]
fn lock_file_holds_this_package_only() {
    let lock = include_str!("../Cargo.lock");
    assert_eq!(lock.matches("[[package]]").count(), 1);
}
