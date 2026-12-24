//! Line tool of the dCBOR experiment. The protocol is in the Line tool section of `PROFILE.md`.

use std::ffi::OsString;
use std::io::{self, BufRead, BufWriter, Write};
use std::process::ExitCode;

use cipherrep_dcbor::notation::{format_hex, format_value, parse_hex, parse_keys, parse_value};
use cipherrep_dcbor::{DecodeError, Limits, decode, decode_closed_map, encode};

const FLAGS: [&str; 4] = [
    "--max-input-len",
    "--max-depth",
    "--max-items",
    "--max-string-len",
];

enum Failure {
    /// A malformed flag or request.
    Setup(String),
    Io(io::Error),
}

impl From<io::Error> for Failure {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(Failure::Setup(message)) => {
            eprintln!("dcbor_tool: {message}");
            ExitCode::from(2)
        }
        Err(Failure::Io(error)) => {
            eprintln!("dcbor_tool: {error}");
            ExitCode::from(1)
        }
    }
}

fn run() -> Result<(), Failure> {
    let limits = parse_flags(std::env::args_os().skip(1)).map_err(Failure::Setup)?;
    let mut input = io::stdin().lock();
    let mut output = BufWriter::new(io::stdout().lock());
    let mut line = Vec::new();
    let mut number = 0_u64;
    while input.read_until(b'\n', &mut line)? > 0 {
        number += 1;
        let request = line.strip_suffix(b"\n").unwrap_or(&line);
        let reply = std::str::from_utf8(request)
            .ok()
            .and_then(|request| answer(request, &limits))
            .ok_or_else(|| Failure::Setup(format!("malformed request on line {number}")))?;
        writeln!(output, "{reply}")?;
        line.clear();
    }
    output.flush()?;
    Ok(())
}

fn parse_flags(mut args: impl Iterator<Item = OsString>) -> Result<Limits, String> {
    let mut values = [None; FLAGS.len()];
    while let Some(flag) = args.next() {
        let slot = FLAGS
            .iter()
            .zip(&mut values)
            .find_map(|(name, slot)| (flag == *name).then_some(slot))
            .ok_or_else(|| format!("unknown argument {flag:?}"))?;
        let value = args
            .next()
            .and_then(|value| parse_limit(value.to_str()?))
            .ok_or_else(|| format!("{flag:?} needs a decimal number in its legal range"))?;
        if slot.replace(value).is_some() {
            return Err(format!("{flag:?} is repeated"));
        }
    }
    let [Some(input_len), Some(depth), Some(items), Some(string_len)] = values else {
        return Err(format!("all of {} are required", FLAGS.join(", ")));
    };
    Limits::new(input_len, depth, items, string_len).map_err(|error| error.to_string())
}

/// Matches `0|[1-9][0-9]*`. `usize::from_str` alone would also take `+1` and `01`.
fn parse_limit(text: &str) -> Option<usize> {
    let canonical = text == "0" || !text.starts_with(['0', '+']);
    canonical.then(|| text.parse().ok())?
}

/// Returns the reply to one request, or `None` if it is malformed.
fn answer(request: &str, limits: &Limits) -> Option<String> {
    let fields: Vec<&str> = request.split('\t').collect();
    Some(match fields.as_slice() {
        ["D", hex] => match decode(&parse_hex(hex).ok()?, limits) {
            Ok(value) => match encode(&value, limits) {
                Ok(bytes) => format!("OK\t{}\t{}", format_value(&value), format_hex(&bytes)),
                Err(error) => encode_error(error.code()),
            },
            Err(error) => decode_error(error),
        },
        ["E", text] => match parse_value(text) {
            Ok(value) => match encode(&value, limits) {
                Ok(bytes) => format!("OK\t{}", format_hex(&bytes)),
                Err(error) => encode_error(error.code()),
            },
            Err(error) => encode_error(error.code()?),
        },
        ["K", keys, hex] => {
            let keys = parse_keys(keys).ok()?;
            match decode_closed_map(&parse_hex(hex).ok()?, limits, &keys) {
                Ok(_) => "OK".to_owned(),
                Err(error) => decode_error(error),
            }
        }
        ["S", hex] => {
            parse_hex(hex).ok()?;
            // The Rust standard library has no SHA-256.
            "OK\t-".to_owned()
        }
        // It has no way to report the language version at run time either.
        ["V"] => "OK\trust\t-".to_owned(),
        _ => return None,
    })
}

fn decode_error(error: DecodeError) -> String {
    format!("ERR\t{}\t{}", error.kind.code(), error.offset)
}

fn encode_error(code: &str) -> String {
    format!("ERR\t{code}\t-")
}
