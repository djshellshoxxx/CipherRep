//! Strict I-JSON (RFC 7493 profile) parser for the portable SDK and `cipherrep-refapp`.
//!
//! Rejects UTF-8 BOM, duplicate object keys, trailing data, and classifies
//! integers outside `[-(2^53 - 1), 2^53 - 1]` as [`JsonValue::UnsafeInt`].
//! Fractional or exponent literals (including `1.0` and `1e2`) remain
//! [`JsonValue::Float`] so integer-typed fields fail closed.

use std::collections::BTreeSet;
use std::fmt;

use serde::de::{self, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};

/// Maximum magnitude of an I-JSON safe integer: `2^53 - 1`.
pub const MAX_SAFE_INT: i64 = (1_i64 << 53) - 1;

/// Minimum I-JSON safe integer: `-(2^53 - 1)`.
pub const MIN_SAFE_INT: i64 = -MAX_SAFE_INT;

/// Largest safe magnitude as `u64`.
pub const MAX_SAFE_MAGNITUDE: u64 = (1_u64 << 53) - 1;

/// True when `v` lies within `[-(2^53 - 1), 2^53 - 1]`.
#[must_use]
pub const fn is_safe_int(v: i64) -> bool {
    v >= MIN_SAFE_INT && v <= MAX_SAFE_INT
}

/// Strict parsed JSON value.
#[derive(Debug, Clone, PartialEq)]
pub enum JsonValue {
    /// JSON `null`.
    Null,
    /// JSON boolean.
    Bool(bool),
    /// Exact integer within `±(2^53 - 1)`.
    Int(i64),
    /// Integer outside `±(2^53 - 1)`.
    UnsafeInt,
    /// Non-integer number literal (including `1.0` and `1e2`).
    Float(f64),
    /// JSON string.
    Str(String),
    /// JSON array.
    Array(Vec<JsonValue>),
    /// JSON object with unique keys preserved in document order.
    Object(Vec<(String, JsonValue)>),
}

impl JsonValue {
    /// Lookup an object key; returns `None` for absent keys or non-objects.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&JsonValue> {
        match self {
            Self::Object(entries) => entries.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    /// The string value, or `None` if `self` is not a string.
    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    /// The safe integer value, or `None` for anything else, including unsafe integers and floats.
    #[must_use]
    pub fn as_int(&self) -> Option<i64> {
        match self {
            Self::Int(v) => Some(*v),
            _ => None,
        }
    }

    /// The array items, or `None` if `self` is not an array.
    #[must_use]
    pub fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            Self::Array(items) => Some(items.as_slice()),
            _ => None,
        }
    }

    /// True if `self` is an object whose member names are all in `allowed`.
    #[must_use]
    pub fn has_only_keys(&self, allowed: &[&str]) -> bool {
        match self {
            Self::Object(entries) => entries.iter().all(|(k, _)| allowed.contains(&k.as_str())),
            _ => false,
        }
    }
}

/// Parse UTF-8 JSON under strict I-JSON rules (rejects BOM, duplicate keys, trailing data).
///
/// # Errors
/// A fixed message that never echoes the input. `cipherrep-refapp` prints it verbatim.
pub fn parse_strict_json(input: &str) -> Result<JsonValue, &'static str> {
    if input.starts_with('\u{FEFF}') {
        return Err("input JSON must not begin with a UTF-8 BOM");
    }
    serde_json::from_str::<JsonValue>(input)
        .map_err(|_| "input failed strict I-JSON parsing (malformed JSON or duplicate key)")
}

/// [`parse_strict_json`] for SDK callers, which supply their own error text.
pub(crate) fn parse_strict(input: &str) -> Result<JsonValue, ()> {
    parse_strict_json(input).map_err(|_| ())
}

fn classify_i64<E: de::Error>(v: i64) -> Result<JsonValue, E> {
    if v.unsigned_abs() <= MAX_SAFE_MAGNITUDE {
        Ok(JsonValue::Int(v))
    } else {
        Ok(JsonValue::UnsafeInt)
    }
}

struct StrictVisitor;

impl<'de> Visitor<'de> for StrictVisitor {
    type Value = JsonValue;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a strict I-JSON value")
    }

    fn visit_bool<E: de::Error>(self, v: bool) -> Result<JsonValue, E> {
        Ok(JsonValue::Bool(v))
    }

    fn visit_i64<E: de::Error>(self, v: i64) -> Result<JsonValue, E> {
        classify_i64(v)
    }

    fn visit_u64<E: de::Error>(self, v: u64) -> Result<JsonValue, E> {
        match i64::try_from(v) {
            Ok(i) => classify_i64(i),
            Err(_) => Ok(JsonValue::UnsafeInt),
        }
    }

    fn visit_f64<E: de::Error>(self, v: f64) -> Result<JsonValue, E> {
        if !v.is_finite() {
            return Err(E::custom("non-finite float"));
        }
        Ok(JsonValue::Float(v))
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<JsonValue, E> {
        Ok(JsonValue::Str(v.to_owned()))
    }

    fn visit_string<E: de::Error>(self, v: String) -> Result<JsonValue, E> {
        Ok(JsonValue::Str(v))
    }

    fn visit_unit<E: de::Error>(self) -> Result<JsonValue, E> {
        Ok(JsonValue::Null)
    }

    fn visit_none<E: de::Error>(self) -> Result<JsonValue, E> {
        Ok(JsonValue::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<JsonValue, A::Error> {
        let mut items = Vec::new();
        while let Some(item) = seq.next_element::<JsonValue>()? {
            items.push(item);
        }
        Ok(JsonValue::Array(items))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<JsonValue, A::Error> {
        let mut entries: Vec<(String, JsonValue)> = Vec::new();
        let mut seen: BTreeSet<String> = BTreeSet::new();
        while let Some(key) = map.next_key::<String>()? {
            if !seen.insert(key.clone()) {
                return Err(<A::Error as de::Error>::custom("duplicate object key"));
            }
            let val = map.next_value::<JsonValue>()?;
            entries.push((key, val));
        }
        Ok(JsonValue::Object(entries))
    }
}

impl<'de> Deserialize<'de> for JsonValue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(StrictVisitor)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use std::fmt::Write;

    #[test]
    fn large_2000_key_object_parses_and_rejects_duplicate_in_subquadratic_time() {
        let mut unique = String::from("{");
        for i in 0..2000_u32 {
            if i > 0 {
                unique.push(',');
            }
            let _ = write!(unique, r#""k{i}":{i}"#);
        }
        unique.push('}');
        let parsed = parse_strict(&unique).unwrap();
        assert_eq!(parsed.get("k0"), Some(&JsonValue::Int(0)));
        assert_eq!(parsed.get("k1999"), Some(&JsonValue::Int(1999)));

        let mut dup = unique[..unique.len() - 1].to_owned();
        dup.push_str(r#","k1999":0}"#);
        assert!(parse_strict(&dup).is_err());
    }

    #[test]
    fn rejects_bom_and_duplicate_keys_and_classifies_unsafe_ints() {
        assert!(parse_strict_json("\u{FEFF}{}").is_err());
        assert!(parse_strict_json(r#"{"a":1,"a":2}"#).is_err());
        assert!(parse_strict_json(r#"{}{}"#).is_err());
        assert!(parse_strict_json(r#"{"a":1} trailing"#).is_err());
        let doc = parse_strict_json(r#"{"ok":42,"flt":42.0,"big":9007199254740992}"#).unwrap();
        assert_eq!(doc.get("ok").and_then(JsonValue::as_int), Some(42));
        assert!(matches!(doc.get("flt"), Some(JsonValue::Float(_))));
        assert!(matches!(doc.get("big"), Some(JsonValue::UnsafeInt)));
    }

    #[test]
    fn strict_parse_table() {
        const BOM: &str = "input JSON must not begin with a UTF-8 BOM";
        const BAD: &str = "input failed strict I-JSON parsing (malformed JSON or duplicate key)";
        let nested = |n: usize| format!("{}{}", "[".repeat(n), "]".repeat(n));

        for (input, message) in [
            ("\u{FEFF}{}".to_owned(), BOM),
            (r#"{"a":{"b":1,"b":2}}"#.to_owned(), BAD),
            (r#"{"a":1} x"#.to_owned(), BAD),
            (r#""\ud800""#.to_owned(), BAD),
            (r#""\udc00""#.to_owned(), BAD),
            ("1e999".to_owned(), BAD),
            (nested(128), BAD),
        ] {
            assert_eq!(parse_strict_json(&input), Err(message), "{input}");
        }

        for (input, expected) in [
            ("9007199254740991", JsonValue::Int(MAX_SAFE_INT)),
            ("-9007199254740991", JsonValue::Int(MIN_SAFE_INT)),
            ("9007199254740992", JsonValue::UnsafeInt),
            ("-9007199254740992", JsonValue::UnsafeInt),
            ("18446744073709551615", JsonValue::UnsafeInt),
            ("-0", JsonValue::Float(-0.0)),
            ("1.0", JsonValue::Float(1.0)),
            ("1e2", JsonValue::Float(100.0)),
        ] {
            assert_eq!(parse_strict_json(input), Ok(expected), "{input}");
        }
        assert!(parse_strict_json(&nested(127)).is_ok());
    }
}
