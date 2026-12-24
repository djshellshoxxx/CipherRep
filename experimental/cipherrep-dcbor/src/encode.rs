//! Deterministic encoder.

use std::collections::BTreeMap;

use crate::error::EncodeError;
use crate::limits::Limits;
use crate::value::{Key, Value};

/// Encodes one value. Map entries may be in any order and are written in encoded key order.
///
/// The size of the output is known only at the end, so this does not bound the work for a very large
/// value.
///
/// # Errors
///
/// Returns the first failure in the order of `PROFILE.md`.
pub fn encode(value: &Value, limits: &Limits) -> Result<Vec<u8>, EncodeError> {
    let mut out = Vec::new();
    write_value(value, limits, 1, &mut out)?;
    if out.len() > limits.max_input_len() {
        return Err(EncodeError::OutputTooLong);
    }
    Ok(out)
}

/// Writes the shortest head for `argument`.
fn write_head(major: u8, argument: u64, out: &mut Vec<u8>) {
    let major = major << 5;
    // Each arm holds only values that fit its cast.
    match argument {
        0..=23 => out.push(major | argument as u8),
        24..=0xff => out.extend([major | 24, argument as u8]),
        0x100..=0xffff => {
            out.push(major | 25);
            out.extend((argument as u16).to_be_bytes());
        }
        0x1_0000..=0xffff_ffff => {
            out.push(major | 26);
            out.extend((argument as u32).to_be_bytes());
        }
        _ => {
            out.push(major | 27);
            out.extend(argument.to_be_bytes());
        }
    }
}

fn write_string(
    major: u8,
    content: &[u8],
    limits: &Limits,
    out: &mut Vec<u8>,
) -> Result<(), EncodeError> {
    if content.len() > limits.max_string_len() {
        return Err(EncodeError::StringTooLong);
    }
    write_head(major, content.len() as u64, out);
    out.extend_from_slice(content);
    Ok(())
}

fn write_key(key: &Key, limits: &Limits, out: &mut Vec<u8>) -> Result<(), EncodeError> {
    match key {
        Key::Uint(n) => write_head(0, *n, out),
        Key::Nint(n) => write_head(1, *n, out),
        Key::Text(text) => write_string(3, text.as_bytes(), limits, out)?,
    }
    Ok(())
}

/// Checks the limits of a container with `count` elements or pairs and writes its head.
fn write_container_head(
    major: u8,
    count: usize,
    limits: &Limits,
    depth: usize,
    out: &mut Vec<u8>,
) -> Result<(), EncodeError> {
    if depth > limits.max_depth() {
        return Err(EncodeError::DepthExceeded);
    }
    if count > limits.max_items() {
        return Err(EncodeError::ContainerTooLong);
    }
    write_head(major, count as u64, out);
    Ok(())
}

/// Writes one item. `depth` is the depth this item has if it is a container.
fn write_value(
    value: &Value,
    limits: &Limits,
    depth: usize,
    out: &mut Vec<u8>,
) -> Result<(), EncodeError> {
    match value {
        Value::Uint(n) => write_head(0, *n, out),
        Value::Nint(n) => write_head(1, *n, out),
        Value::Bytes(bytes) => write_string(2, bytes, limits, out)?,
        Value::Text(text) => write_string(3, text.as_bytes(), limits, out)?,
        Value::Array(items) => {
            write_container_head(4, items.len(), limits, depth, out)?;
            for item in items {
                write_value(item, limits, depth + 1, out)?;
            }
        }
        Value::Map(entries) => {
            write_container_head(5, entries.len(), limits, depth, out)?;
            let mut sorted = BTreeMap::new();
            let mut duplicate = false;
            for (key, value) in entries {
                let mut encoded_key = Vec::new();
                write_key(key, limits, &mut encoded_key)?;
                let mut encoded_value = Vec::new();
                write_value(value, limits, depth + 1, &mut encoded_value)?;
                duplicate |= sorted.insert(encoded_key, encoded_value).is_some();
            }
            // Reported only now, because a failure inside any entry comes first.
            if duplicate {
                return Err(EncodeError::DuplicateKey);
            }
            for (key, value) in &sorted {
                out.extend_from_slice(key);
                out.extend_from_slice(value);
            }
        }
        Value::Bool(false) => out.push(0xf4),
        Value::Bool(true) => out.push(0xf5),
        Value::Null => out.push(0xf6),
    }
    Ok(())
}
