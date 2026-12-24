//! Value notation and hex, as used by the vectors and the line tool.

use std::str::Split;

use crate::error::NotationError;
use crate::value::{Key, Value};

/// Deepest bracket nesting that is still well-formed.
const MAX_NESTING: usize = 256;

/// Syntax tree. Reading has two steps over the whole text, so range, UTF-8 and key type errors must
/// wait until all of the syntax has been accepted.
enum Syntax<'a> {
    /// The number after `i`.
    Int(&'a str),
    Bytes(Vec<u8>),
    Text(Vec<u8>),
    Bool(bool),
    Null,
    Array(Vec<Syntax<'a>>),
    Map(Vec<(Syntax<'a>, Syntax<'a>)>),
}

/// Reads a value.
///
/// # Errors
///
/// `Malformed` for a syntax error anywhere in the text, else the first conversion error from left to
/// right.
pub fn parse_value(text: &str) -> Result<Value, NotationError> {
    to_value(parse_syntax(text)?)
}

/// Reads an array of map keys such as `[ i1 t61 ]`.
///
/// # Errors
///
/// `Malformed` for anything except an array of valid integers and texts.
pub fn parse_keys(text: &str) -> Result<Vec<Key>, NotationError> {
    let Syntax::Array(items) = parse_syntax(text)? else {
        return Err(NotationError::Malformed);
    };
    let keys: Result<_, _> = items.into_iter().map(to_key).collect();
    keys.map_err(|_| NotationError::Malformed)
}

/// Reads lowercase hex. The empty text is the empty byte string.
///
/// # Errors
///
/// `Malformed` for an odd length or any other character.
pub fn parse_hex(text: &str) -> Result<Vec<u8>, NotationError> {
    let (pairs, []) = text.as_bytes().as_chunks::<2>() else {
        return Err(NotationError::Malformed);
    };
    pairs
        .iter()
        .map(|&[high, low]| Ok((nibble(high)? << 4) | nibble(low)?))
        .collect()
}

/// Writes lowercase hex.
pub fn format_hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .flat_map(|&byte| [byte >> 4, byte & 0xf])
        .filter_map(|digit| char::from_digit(u32::from(digit), 16))
        .collect()
}

/// Writes a value, with map entries in the order they have in `value`.
pub fn format_value(value: &Value) -> String {
    let mut out = String::new();
    write_value(value, &mut out);
    out
}

fn nibble(digit: u8) -> Result<u8, NotationError> {
    match digit {
        b'0'..=b'9' => Ok(digit - b'0'),
        b'a'..=b'f' => Ok(digit - b'a' + 10),
        _ => Err(NotationError::Malformed),
    }
}

fn parse_syntax(text: &str) -> Result<Syntax<'_>, NotationError> {
    let mut tokens = text.split(' ');
    let syntax = parse_item(next(&mut tokens)?, &mut tokens, 0)?;
    match tokens.next() {
        None => Ok(syntax),
        Some(_) => Err(NotationError::Malformed),
    }
}

fn next<'a>(tokens: &mut Split<'a, char>) -> Result<&'a str, NotationError> {
    tokens.next().ok_or(NotationError::Malformed)
}

/// Reads the item that starts with `token`, inside `nesting` open brackets. A closing bracket in the
/// wrong place and the empty token of a double space end in the last arm.
fn parse_item<'a>(
    token: &'a str,
    tokens: &mut Split<'a, char>,
    nesting: usize,
) -> Result<Syntax<'a>, NotationError> {
    match token {
        "T" => return Ok(Syntax::Bool(true)),
        "F" => return Ok(Syntax::Bool(false)),
        "N" => return Ok(Syntax::Null),
        "[" | "{" if nesting == MAX_NESTING => return Err(NotationError::Malformed),
        "[" => {
            let mut items = Vec::new();
            loop {
                match next(tokens)? {
                    "]" => return Ok(Syntax::Array(items)),
                    token => items.push(parse_item(token, tokens, nesting + 1)?),
                }
            }
        }
        "{" => {
            let mut entries = Vec::new();
            loop {
                match next(tokens)? {
                    "}" => return Ok(Syntax::Map(entries)),
                    token => {
                        let key = parse_item(token, tokens, nesting + 1)?;
                        let value = parse_item(next(tokens)?, tokens, nesting + 1)?;
                        entries.push((key, value));
                    }
                }
            }
        }
        _ => {}
    }
    if let Some(number) = token.strip_prefix('i')
        && is_integer(number)
    {
        Ok(Syntax::Int(number))
    } else if let Some(hex) = token.strip_prefix('b') {
        Ok(Syntax::Bytes(parse_hex(hex)?))
    } else if let Some(hex) = token.strip_prefix('t') {
        Ok(Syntax::Text(parse_hex(hex)?))
    } else {
        Err(NotationError::Malformed)
    }
}

/// Matches `0|-?[1-9][0-9]*`.
fn is_integer(number: &str) -> bool {
    let digits = number.strip_prefix('-').unwrap_or(number);
    number == "0"
        || (!digits.is_empty()
            && !digits.starts_with('0')
            && digits.bytes().all(|digit| digit.is_ascii_digit()))
}

fn to_value(syntax: Syntax<'_>) -> Result<Value, NotationError> {
    Ok(match syntax {
        Syntax::Int(number) => match to_integer(number)? {
            (false, argument) => Value::Uint(argument),
            (true, argument) => Value::Nint(argument),
        },
        Syntax::Bytes(bytes) => Value::Bytes(bytes),
        Syntax::Text(bytes) => Value::Text(to_text(bytes)?),
        Syntax::Bool(value) => Value::Bool(value),
        Syntax::Null => Value::Null,
        Syntax::Array(items) => {
            Value::Array(items.into_iter().map(to_value).collect::<Result<_, _>>()?)
        }
        Syntax::Map(entries) => Value::Map(
            entries
                .into_iter()
                .map(|(key, value)| Ok((to_key(key)?, to_value(value)?)))
                .collect::<Result<_, _>>()?,
        ),
    })
}

fn to_key(syntax: Syntax<'_>) -> Result<Key, NotationError> {
    match syntax {
        Syntax::Int(number) => Ok(match to_integer(number)? {
            (false, argument) => Key::Uint(argument),
            (true, argument) => Key::Nint(argument),
        }),
        Syntax::Text(bytes) => Ok(Key::Text(to_text(bytes)?)),
        _ => Err(NotationError::KeyTypeForbidden),
    }
}

/// Returns whether the number is negative, and its CBOR argument. A number too large for `i128`
/// fails to parse, so the count of digits needs no limit of its own.
fn to_integer(number: &str) -> Result<(bool, u64), NotationError> {
    let out_of_range = NotationError::IntOutOfRange;
    let number: i128 = number.parse().map_err(|_| out_of_range)?;
    let negative = number < 0;
    let argument = if negative { -1 - number } else { number };
    let argument = u64::try_from(argument).map_err(|_| out_of_range)?;
    Ok((negative, argument))
}

fn to_text(bytes: Vec<u8>) -> Result<String, NotationError> {
    String::from_utf8(bytes).map_err(|_| NotationError::InvalidUtf8)
}

fn push(token: &str, out: &mut String) {
    if !out.is_empty() {
        out.push(' ');
    }
    out.push_str(token);
}

fn write_value(value: &Value, out: &mut String) {
    match value {
        Value::Uint(n) => push(&format!("i{n}"), out),
        Value::Nint(n) => push(&format_negative(*n), out),
        Value::Bytes(bytes) => push(&format!("b{}", format_hex(bytes)), out),
        Value::Text(text) => push(&format_text(text), out),
        Value::Array(items) => {
            push("[", out);
            for item in items {
                write_value(item, out);
            }
            push("]", out);
        }
        Value::Map(entries) => {
            push("{", out);
            for (key, value) in entries {
                match key {
                    Key::Uint(n) => push(&format!("i{n}"), out),
                    Key::Nint(n) => push(&format_negative(*n), out),
                    Key::Text(text) => push(&format_text(text), out),
                }
                write_value(value, out);
            }
            push("}", out);
        }
        Value::Bool(true) => push("T", out),
        Value::Bool(false) => push("F", out),
        Value::Null => push("N", out),
    }
}

/// `-1 - n` does not fit 64 bits for the largest `n`.
fn format_negative(n: u64) -> String {
    format!("i{}", -1 - i128::from(n))
}

fn format_text(text: &str) -> String {
    format!("t{}", format_hex(text.as_bytes()))
}
