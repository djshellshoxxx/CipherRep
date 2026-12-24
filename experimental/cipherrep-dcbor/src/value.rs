//! The data model. Types outside the profile (floats, tags, other simple values) have no variant.

/// One value of the profile.
///
/// Equality of maps depends on entry order. [`decode`](crate::decode()) returns entries in encoded
/// order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    /// Unsigned integer.
    Uint(u64),
    /// Negative integer: `Nint(n)` is `-1 - n`, so `Nint(0)` is -1.
    Nint(u64),
    /// Byte string.
    Bytes(Vec<u8>),
    /// Text string.
    Text(String),
    /// Array.
    Array(Vec<Value>),
    /// Map entries. The encoder accepts any order and rejects equal keys.
    Map(Vec<(Key, Value)>),
    /// `true` or `false`.
    Bool(bool),
    /// `null`.
    Null,
}

/// A map key: an integer or a text string.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Key {
    /// Unsigned integer.
    Uint(u64),
    /// Negative integer: `Nint(n)` is `-1 - n`.
    Nint(u64),
    /// Text string.
    Text(String),
}
