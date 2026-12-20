//! Strict JSON value model.
//!
//! Rejects duplicate object keys and flags integers outside the safe range
//! +-(2^53-1). Non-integer number literals (including `1.0` and `1e2`) are kept
//! as [`Json::Float`] so that integer-typed fields can reject them.
use std::collections::BTreeSet;
use std::fmt;

use serde::de::{self, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};

/// Largest magnitude accepted as an exact integer: 2^53 - 1.
pub const MAX_SAFE_MAGNITUDE: u64 = (1 << 53) - 1;

/// A parsed JSON value under strict rules.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum Json {
    /// JSON `null`.
    Null,
    /// JSON boolean.
    Bool(bool),
    /// Integer within +-(2^53-1).
    Int(i64),
    /// Integer outside +-(2^53-1); an encoding error wherever an integer is required.
    UnsafeInt,
    /// Any non-integer number literal, including `1.0` and `1e2`.
    Float(f64),
    /// JSON string.
    Str(String),
    /// JSON array.
    Array(Vec<Json>),
    /// JSON object with keys kept in document order; duplicates are rejected at parse time.
    Object(Vec<(String, Json)>),
}

impl Json {
    /// Look up a member of an object. Returns `None` for non-objects or absent keys.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Self::Object(members) => members.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
}

/// Parse a single JSON document with strict rules.
///
/// PROVISIONAL (not normative): errors from this function become FILE-LEVEL findings
/// ("strict parse failed") in the runner, not per-fixture `INVALID/INVALID_ENCODING`
/// verdicts. Integers within u64 but beyond +-(2^53-1) are per-fixture `UnsafeInt`
/// (INVALID_ENCODING). The split is a DECISION from R4-LANE-C.md, not yet approved.
/// See crates/README.md.
///
/// # Errors
/// Returns an error on invalid JSON, trailing characters, duplicate object keys,
/// or integers beyond the u64 range that serde_json cannot represent.
pub fn parse_strict(input: &str) -> Result<Json, serde_json::Error> {
    serde_json::from_str::<Json>(input)
}

fn classify_i64<E: de::Error>(v: i64) -> Result<Json, E> {
    Ok(if v.unsigned_abs() <= MAX_SAFE_MAGNITUDE {
        Json::Int(v)
    } else {
        Json::UnsafeInt
    })
}

struct JsonVisitor;

impl<'de> Visitor<'de> for JsonVisitor {
    type Value = Json;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a strict JSON value")
    }

    fn visit_bool<E: de::Error>(self, v: bool) -> Result<Json, E> {
        Ok(Json::Bool(v))
    }

    fn visit_i64<E: de::Error>(self, v: i64) -> Result<Json, E> {
        classify_i64(v)
    }

    fn visit_u64<E: de::Error>(self, v: u64) -> Result<Json, E> {
        match i64::try_from(v) {
            Ok(i) => classify_i64(i),
            Err(_) => Ok(Json::UnsafeInt),
        }
    }

    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Json, E> {
        Ok(Json::Float(v))
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<Json, E> {
        Ok(Json::Str(v.to_owned()))
    }

    fn visit_string<E: de::Error>(self, v: String) -> Result<Json, E> {
        Ok(Json::Str(v))
    }

    fn visit_unit<E: de::Error>(self) -> Result<Json, E> {
        Ok(Json::Null)
    }

    fn visit_none<E: de::Error>(self) -> Result<Json, E> {
        Ok(Json::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Json, A::Error> {
        let mut items = Vec::new();
        while let Some(item) = seq.next_element::<Json>()? {
            items.push(item);
        }
        Ok(Json::Array(items))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Json, A::Error> {
        let mut members: Vec<(String, Json)> = Vec::new();
        let mut seen: BTreeSet<String> = BTreeSet::new();
        while let Some(key) = map.next_key::<String>()? {
            if !seen.insert(key.clone()) {
                return Err(<A::Error as de::Error>::custom(format!(
                    "duplicate object key {key:?}"
                )));
            }
            let value = map.next_value::<Json>()?;
            members.push((key, value));
        }
        Ok(Json::Object(members))
    }
}

impl<'de> Deserialize<'de> for Json {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(JsonVisitor)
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
        assert_eq!(parsed.get("k0"), Some(&Json::Int(0)));
        assert_eq!(parsed.get("k1999"), Some(&Json::Int(1999)));

        let mut dup = unique[..unique.len() - 1].to_owned();
        dup.push_str(r#","k0":9999}"#);
        assert!(parse_strict(&dup).is_err());
    }
}
