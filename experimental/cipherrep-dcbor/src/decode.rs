//! Strict decoder.

use std::cmp::Ordering;
use std::collections::HashSet;

use crate::error::{DecodeError, DecodeErrorKind};
use crate::limits::Limits;
use crate::value::{Key, Value};

/// Decodes one value from the whole input.
///
/// # Errors
///
/// Returns the first failure in the order of `PROFILE.md`, with its byte offset.
pub fn decode(bytes: &[u8], limits: &Limits) -> Result<Value, DecodeError> {
    Decoder::new(bytes, limits, None).document()
}

/// Decodes a top-level map whose keys must all be in `allowed`.
///
/// Order and repeats in `allowed` do not matter, absent keys are not an error, and maps nested in
/// values are not checked.
///
/// # Errors
///
/// Every error of [`decode`] comes first, then `NOT_A_MAP`, then `UNKNOWN_KEY` at the first key that
/// is not allowed.
pub fn decode_closed_map(
    bytes: &[u8],
    limits: &Limits,
    allowed: &[Key],
) -> Result<Vec<(Key, Value)>, DecodeError> {
    let mut decoder = Decoder::new(bytes, limits, Some(allowed.iter().collect()));
    let Value::Map(entries) = decoder.document()? else {
        return fail(DecodeErrorKind::NotAMap, 0);
    };
    match decoder.unknown_key {
        Some(offset) => fail(DecodeErrorKind::UnknownKey, offset),
        None => Ok(entries),
    }
}

fn fail<T>(kind: DecodeErrorKind, offset: usize) -> Result<T, DecodeError> {
    Err(DecodeError { kind, offset })
}

struct Decoder<'a> {
    input: &'a [u8],
    pos: usize,
    limits: &'a Limits,
    /// Keys allowed in the top-level map, for [`decode_closed_map`] only.
    allowed: Option<HashSet<&'a Key>>,
    /// Offset of the first top-level key outside `allowed`.
    unknown_key: Option<usize>,
}

struct Head {
    at: usize,
    major: u8,
    argument: u64,
}

impl<'a> Decoder<'a> {
    fn new(input: &'a [u8], limits: &'a Limits, allowed: Option<HashSet<&'a Key>>) -> Self {
        Self {
            input,
            pos: 0,
            limits,
            allowed,
            unknown_key: None,
        }
    }

    /// Steps 0 and 11 around the top-level item.
    fn document(&mut self) -> Result<Value, DecodeError> {
        if self.input.len() > self.limits.max_input_len() {
            return fail(DecodeErrorKind::InputTooLong, 0);
        }
        let value = self.item(1)?;
        if self.pos < self.input.len() {
            return fail(DecodeErrorKind::TrailingBytes, self.pos);
        }
        Ok(value)
    }

    fn remaining(&self) -> usize {
        self.input.len().saturating_sub(self.pos)
    }

    /// Consumes `count` bytes, or nothing if fewer are left.
    fn take(&mut self, count: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(count)?;
        let taken = self.input.get(self.pos..end)?;
        self.pos = end;
        Some(taken)
    }

    /// Steps 1 to 7.
    fn head(&mut self, is_key: bool) -> Result<Head, DecodeError> {
        let at = self.pos;
        let Some(&initial) = self.input.get(at) else {
            return fail(DecodeErrorKind::Truncated, at);
        };
        self.pos += 1;
        let major = initial >> 5;
        let info = initial & 0x1f;
        match (major, info) {
            (_, 28..=30) | (0 | 1 | 6, 31) => return fail(DecodeErrorKind::ReservedInfo, at),
            (2..=5, 31) => return fail(DecodeErrorKind::IndefiniteLength, at),
            (_, 31) => return fail(DecodeErrorKind::UnexpectedBreak, at),
            (6, _) => return fail(DecodeErrorKind::TagForbidden, at),
            (7, 25..=27) => return fail(DecodeErrorKind::FloatForbidden, at),
            (7, 0..=19 | 23..) => return fail(DecodeErrorKind::SimpleForbidden, at),
            _ => {}
        }
        if is_key && !matches!(major, 0 | 1 | 3) {
            return fail(DecodeErrorKind::KeyTypeForbidden, at);
        }
        let (width, least) = match info {
            24 => (1, 24),
            25 => (2, 1 << 8),
            26 => (4, 1 << 16),
            27 => (8, 1 << 32),
            _ => (0, 0),
        };
        let Some(bytes) = self.take(width) else {
            return fail(DecodeErrorKind::Truncated, at);
        };
        let argument = if width == 0 {
            u64::from(info)
        } else {
            bytes.iter().fold(0, |n, &b| (n << 8) | u64::from(b))
        };
        if argument < least {
            return fail(DecodeErrorKind::NonShortest, at);
        }
        Ok(Head {
            at,
            major,
            argument,
        })
    }

    /// Reads one item. `depth` is the depth this item has if it is a container.
    fn item(&mut self, depth: usize) -> Result<Value, DecodeError> {
        let head = self.head(false)?;
        Ok(match (head.major, head.argument) {
            (0, n) => Value::Uint(n),
            (1, n) => Value::Nint(n),
            (2, _) => Value::Bytes(self.string(&head)?.to_vec()),
            (3, _) => Value::Text(self.text(&head)?),
            (4, _) => Value::Array(self.array(&head, depth)?),
            (5, _) => Value::Map(self.map(&head, depth)?),
            (7, 20) => Value::Bool(false),
            (7, 21) => Value::Bool(true),
            (7, 22) => Value::Null,
            // `head` has already rejected every other combination.
            _ => return fail(DecodeErrorKind::SimpleForbidden, head.at),
        })
    }

    fn key(&mut self) -> Result<Key, DecodeError> {
        let head = self.head(true)?;
        Ok(match head.major {
            0 => Key::Uint(head.argument),
            1 => Key::Nint(head.argument),
            3 => Key::Text(self.text(&head)?),
            // `head` has already rejected every other major type.
            _ => return fail(DecodeErrorKind::KeyTypeForbidden, head.at),
        })
    }

    /// Step 8 without the UTF-8 check.
    fn string(&mut self, head: &Head) -> Result<&'a [u8], DecodeError> {
        if head.argument > self.limits.max_string_len() as u64 {
            return fail(DecodeErrorKind::StringTooLong, head.at);
        }
        usize::try_from(head.argument)
            .ok()
            .and_then(|len| self.take(len))
            .map_or_else(|| fail(DecodeErrorKind::Truncated, head.at), Ok)
    }

    fn text(&mut self, head: &Head) -> Result<String, DecodeError> {
        match std::str::from_utf8(self.string(head)?) {
            Ok(text) => Ok(text.to_owned()),
            Err(_) => fail(DecodeErrorKind::InvalidUtf8, head.at),
        }
    }

    /// Step 9. `bytes_each` is the least number of bytes one element or pair takes.
    fn enter(&self, head: &Head, depth: usize, bytes_each: u64) -> Result<(), DecodeError> {
        if depth > self.limits.max_depth() {
            return fail(DecodeErrorKind::DepthExceeded, head.at);
        }
        if head.argument > self.limits.max_items() as u64 {
            return fail(DecodeErrorKind::ContainerTooLong, head.at);
        }
        // The check above bounds the argument by 2^31 - 1, so the product fits.
        if head.argument * bytes_each > self.remaining() as u64 {
            return fail(DecodeErrorKind::Truncated, head.at);
        }
        Ok(())
    }

    // The vectors below grow with the elements that were read. Reserving the declared count would
    // let each of up to 128 nested heads claim all of the remaining input again.

    fn array(&mut self, head: &Head, depth: usize) -> Result<Vec<Value>, DecodeError> {
        self.enter(head, depth, 1)?;
        let mut items = Vec::new();
        for _ in 0..head.argument {
            items.push(self.item(depth + 1)?);
        }
        Ok(items)
    }

    /// Step 10. Keys are compared as slices of the input, each with the one before it only.
    fn map(&mut self, head: &Head, depth: usize) -> Result<Vec<(Key, Value)>, DecodeError> {
        self.enter(head, depth, 2)?;
        let input = self.input;
        let mut entries = Vec::new();
        let mut previous: Option<&[u8]> = None;
        for _ in 0..head.argument {
            let at = self.pos;
            let key = self.key()?;
            // The range is always valid; the empty default would be reported as unsorted.
            let encoded = input.get(at..self.pos).unwrap_or_default();
            match previous.map(|previous| encoded.cmp(previous)) {
                Some(Ordering::Less) => return fail(DecodeErrorKind::UnsortedKeys, at),
                Some(Ordering::Equal) => return fail(DecodeErrorKind::DuplicateKey, at),
                Some(Ordering::Greater) | None => {}
            }
            previous = Some(encoded);
            if depth == 1
                && self.unknown_key.is_none()
                && self.allowed.as_ref().is_some_and(|set| !set.contains(&key))
            {
                self.unknown_key = Some(at);
            }
            entries.push((key, self.item(depth + 1)?));
        }
        Ok(entries)
    }
}
