//! ciborium comparison oracle for the dCBOR experiment. Experimental and unqualified; it does not
//! decide owner gate D4 or admit ciborium anywhere else.
//!
//! It takes the four limit flags of `../PROFILE.md`, `--mode raw|reencode|strict`, and `D` requests
//! only. A reply is `OK` or `ERR<TAB>ORACLE<TAB>-`: ciborium's error positions do not map to the
//! offsets of the profile, so only accept or reject is compared.
//!
//! - `raw`: `ciborium` decodes a value from the front of the input.
//! - `reencode`: also no byte is left over, and encoding the value gives the input back.
//! - `strict`: also the data model, key order and limits of the profile.

#![forbid(unsafe_code)]

use std::io::{self, BufRead, Cursor, Write};
use std::process::ExitCode;

use ciborium::Value;

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Raw,
    Reencode,
    Strict,
}

struct Limits {
    input_len: usize,
    depth: usize,
    items: usize,
    string_len: usize,
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some((mode, limits)) = parse_flags(&args) else {
        eprintln!("oracle: needs --mode raw|reencode|strict and the four limit flags, each once");
        return ExitCode::from(2);
    };
    match run(mode, &limits) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("oracle: {error}");
            ExitCode::from(2)
        }
    }
}

fn run(mode: Mode, limits: &Limits) -> io::Result<()> {
    let mut output = io::stdout().lock();
    for line in io::stdin().lock().lines() {
        let line = line?;
        let input = line.strip_prefix("D\t").and_then(parse_hex);
        let Some(input) = input else {
            return Err(io::Error::other("malformed request"));
        };
        let reply = if accepts(mode, limits, &input) {
            "OK"
        } else {
            "ERR\tORACLE\t-"
        };
        writeln!(output, "{reply}")?;
    }
    Ok(())
}

fn parse_flags(args: &[String]) -> Option<(Mode, Limits)> {
    let (mut mode, mut values) = (None, [None; 4]);
    let (pairs, []) = args.as_chunks::<2>() else {
        return None;
    };
    for [flag, value] in pairs {
        let slot = match flag.as_str() {
            "--mode" => {
                let parsed = match value.as_str() {
                    "raw" => Mode::Raw,
                    "reencode" => Mode::Reencode,
                    "strict" => Mode::Strict,
                    _ => return None,
                };
                if mode.replace(parsed).is_some() {
                    return None;
                }
                continue;
            }
            "--max-input-len" => values.get_mut(0)?,
            "--max-depth" => values.get_mut(1)?,
            "--max-items" => values.get_mut(2)?,
            "--max-string-len" => values.get_mut(3)?,
            _ => return None,
        };
        if slot.replace(value.parse().ok()?).is_some() {
            return None;
        }
    }
    let [Some(input_len), Some(depth), Some(items), Some(string_len)] = values else {
        return None;
    };
    Some((
        mode?,
        Limits {
            input_len,
            depth,
            items,
            string_len,
        },
    ))
}

fn parse_hex(text: &str) -> Option<Vec<u8>> {
    let (pairs, []) = text.as_bytes().as_chunks::<2>() else {
        return None;
    };
    pairs
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok())
        .collect()
}

fn accepts(mode: Mode, limits: &Limits, input: &[u8]) -> bool {
    let strict = mode == Mode::Strict;
    if strict && input.len() > limits.input_len {
        return false;
    }
    let mut reader = Cursor::new(input);
    // ciborium counts each array, map and tag against its recursion limit.
    let decoded: Result<Value, _> = if strict {
        ciborium::de::from_reader_with_recursion_limit(&mut reader, limits.depth)
    } else {
        ciborium::from_reader(&mut reader)
    };
    let Ok(value) = decoded else {
        return false;
    };
    if mode == Mode::Raw {
        return true;
    }
    reader.position() == input.len() as u64
        && encode(&value).is_some_and(|bytes| bytes == input)
        && (!strict || in_profile(&value, limits))
}

fn encode(value: &Value) -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    ciborium::into_writer(value, &mut bytes).ok()?;
    Some(bytes)
}

/// The rules ciborium has no setting for. Depth is left to its recursion limit.
fn in_profile(value: &Value, limits: &Limits) -> bool {
    match value {
        Value::Integer(_) | Value::Bool(_) | Value::Null => true,
        Value::Bytes(bytes) => bytes.len() <= limits.string_len,
        Value::Text(text) => text.len() <= limits.string_len,
        Value::Array(items) => {
            items.len() <= limits.items && items.iter().all(|item| in_profile(item, limits))
        }
        Value::Map(entries) => {
            let mut previous = Vec::new();
            entries.len() <= limits.items
                && entries.iter().all(|(key, value)| {
                    let Some(encoded) = encode(key) else {
                        return false;
                    };
                    // An encoded key is never empty, so the first one is always greater.
                    let ascending = encoded > previous;
                    previous = encoded;
                    ascending
                        && matches!(key, Value::Integer(_) | Value::Text(_))
                        && in_profile(key, limits)
                        && in_profile(value, limits)
                })
        }
        // Float, Tag, and whatever a later version adds to the non-exhaustive enum.
        _ => false,
    }
}
