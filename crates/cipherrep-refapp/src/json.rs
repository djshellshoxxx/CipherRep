//! Strict I-JSON parser for `cipherrep-refapp` input documents.
//!
//! Rejects UTF-8 BOM, duplicate object keys, trailing data, and classifies integers
//! outside the I-JSON safe range `[-(2^53 - 1), 2^53 - 1]` so malformed CLI inputs
//! always fail closed.

use std::collections::BTreeSet;
use std::fmt;

use cipherrep_sdk::{MAX_SAFE_INT, is_safe_int};
use serde::de::{self, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};

/// Strict parsed JSON value preserving exact integer vs float distinction.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum StrictJson {
    Null,
    Bool(bool),
    Int(i64),
    UnsafeInt,
    Float(f64),
    Str(String),
    Array(Vec<StrictJson>),
    Object(Vec<(String, StrictJson)>),
}

impl StrictJson {
    #[must_use]
    pub(crate) fn get(&self, key: &str) -> Option<&StrictJson> {
        match self {
            Self::Object(entries) => entries.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    #[must_use]
    pub(crate) fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    #[must_use]
    pub(crate) fn as_int(&self) -> Option<i64> {
        match self {
            Self::Int(v) => Some(*v),
            _ => None,
        }
    }

    #[must_use]
    pub(crate) fn as_array(&self) -> Option<&[StrictJson]> {
        match self {
            Self::Array(items) => Some(items.as_slice()),
            _ => None,
        }
    }

    #[must_use]
    pub(crate) fn has_only_keys(&self, allowed: &[&str]) -> bool {
        match self {
            Self::Object(entries) => entries.iter().all(|(k, _)| allowed.contains(&k.as_str())),
            _ => false,
        }
    }
}

/// Parse UTF-8 JSON strictly (rejects UTF-8 BOM, duplicate object keys, and trailing bytes).
pub(crate) fn parse_strict_json(input: &str) -> Result<StrictJson, &'static str> {
    if input.starts_with('\u{FEFF}') {
        return Err("input JSON must not begin with a UTF-8 BOM");
    }
    serde_json::from_str::<StrictJson>(input)
        .map_err(|_| "input failed strict I-JSON parsing (malformed JSON or duplicate key)")
}

fn classify_i64<E: de::Error>(v: i64) -> Result<StrictJson, E> {
    if is_safe_int(v) {
        Ok(StrictJson::Int(v))
    } else {
        Ok(StrictJson::UnsafeInt)
    }
}

struct StrictVisitor;

impl<'de> Visitor<'de> for StrictVisitor {
    type Value = StrictJson;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a strict I-JSON value")
    }

    fn visit_bool<E: de::Error>(self, v: bool) -> Result<StrictJson, E> {
        Ok(StrictJson::Bool(v))
    }

    fn visit_i64<E: de::Error>(self, v: i64) -> Result<StrictJson, E> {
        classify_i64(v)
    }

    fn visit_u64<E: de::Error>(self, v: u64) -> Result<StrictJson, E> {
        if v <= MAX_SAFE_INT.unsigned_abs() {
            match i64::try_from(v) {
                Ok(i) => Ok(StrictJson::Int(i)),
                Err(_) => Ok(StrictJson::UnsafeInt),
            }
        } else {
            Ok(StrictJson::UnsafeInt)
        }
    }

    fn visit_f64<E: de::Error>(self, v: f64) -> Result<StrictJson, E> {
        if !v.is_finite() {
            return Err(E::custom("non-finite float"));
        }
        Ok(StrictJson::Float(v))
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<StrictJson, E> {
        Ok(StrictJson::Str(v.to_owned()))
    }

    fn visit_string<E: de::Error>(self, v: String) -> Result<StrictJson, E> {
        Ok(StrictJson::Str(v))
    }

    fn visit_unit<E: de::Error>(self) -> Result<StrictJson, E> {
        Ok(StrictJson::Null)
    }

    fn visit_none<E: de::Error>(self) -> Result<StrictJson, E> {
        Ok(StrictJson::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<StrictJson, A::Error> {
        let mut items = Vec::new();
        while let Some(item) = seq.next_element::<StrictJson>()? {
            items.push(item);
        }
        Ok(StrictJson::Array(items))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<StrictJson, A::Error> {
        let mut entries: Vec<(String, StrictJson)> = Vec::new();
        let mut seen: BTreeSet<String> = BTreeSet::new();
        while let Some(key) = map.next_key::<String>()? {
            if !seen.insert(key.clone()) {
                return Err(<A::Error as de::Error>::custom("duplicate object key"));
            }
            let val = map.next_value::<StrictJson>()?;
            entries.push((key, val));
        }
        Ok(StrictJson::Object(entries))
    }
}

impl<'de> Deserialize<'de> for StrictJson {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(StrictVisitor)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn rejects_bom_and_duplicate_keys_and_classifies_unsafe_ints() {
        assert!(parse_strict_json("\u{FEFF}{}").is_err());
        assert!(parse_strict_json(r#"{"a":1,"a":2}"#).is_err());
        assert!(parse_strict_json(r#"{}{}"#).is_err());
        assert!(parse_strict_json(r#"{"a":1} trailing"#).is_err());
        let doc = parse_strict_json(r#"{"ok":42,"flt":42.0,"big":9007199254740992}"#).unwrap();
        assert_eq!(doc.get("ok").and_then(StrictJson::as_int), Some(42));
        assert!(matches!(doc.get("flt"), Some(StrictJson::Float(_))));
        assert!(matches!(doc.get("big"), Some(StrictJson::UnsafeInt)));
    }
}
