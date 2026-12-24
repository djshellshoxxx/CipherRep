//! Error types. The `code` strings are the prototype-local codes of `PROFILE.md`.

use core::fmt;

/// A decoding failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodeError {
    /// What was wrong.
    pub kind: DecodeErrorKind,
    /// Byte offset from the start of the whole input.
    pub offset: usize,
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} at offset {}", self.kind.code(), self.offset)
    }
}

impl std::error::Error for DecodeError {}

/// Reasons for a [`DecodeError`]. The last two come from
/// [`decode_closed_map`](crate::decode_closed_map) only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodeErrorKind {
    /// The input is longer than `max_input_len`.
    InputTooLong,
    /// The input ends inside an item.
    Truncated,
    /// Reserved additional information.
    ReservedInfo,
    /// Indefinite-length string or container.
    IndefiniteLength,
    /// Break outside an indefinite-length item.
    UnexpectedBreak,
    /// Tagged item.
    TagForbidden,
    /// Floating-point item.
    FloatForbidden,
    /// Simple value other than false, true and null.
    SimpleForbidden,
    /// Map key that is not an integer or a text string.
    KeyTypeForbidden,
    /// Argument that would fit a shorter head.
    NonShortest,
    /// String longer than `max_string_len`.
    StringTooLong,
    /// Text string that is not valid UTF-8.
    InvalidUtf8,
    /// Container nested deeper than `max_depth`.
    DepthExceeded,
    /// Container with more than `max_items` elements or pairs.
    ContainerTooLong,
    /// Map key equal to the previous key.
    DuplicateKey,
    /// Map key lower than the previous key.
    UnsortedKeys,
    /// Bytes after the top-level item.
    TrailingBytes,
    /// The top-level item is not a map.
    NotAMap,
    /// A top-level key outside the allowed set.
    UnknownKey,
}

impl DecodeErrorKind {
    /// The code of the profile.
    pub const fn code(self) -> &'static str {
        match self {
            Self::InputTooLong => "INPUT_TOO_LONG",
            Self::Truncated => "TRUNCATED",
            Self::ReservedInfo => "RESERVED_INFO",
            Self::IndefiniteLength => "INDEFINITE_LENGTH",
            Self::UnexpectedBreak => "UNEXPECTED_BREAK",
            Self::TagForbidden => "TAG_FORBIDDEN",
            Self::FloatForbidden => "FLOAT_FORBIDDEN",
            Self::SimpleForbidden => "SIMPLE_FORBIDDEN",
            Self::KeyTypeForbidden => "KEY_TYPE_FORBIDDEN",
            Self::NonShortest => "NON_SHORTEST",
            Self::StringTooLong => "STRING_TOO_LONG",
            Self::InvalidUtf8 => "INVALID_UTF8",
            Self::DepthExceeded => "DEPTH_EXCEEDED",
            Self::ContainerTooLong => "CONTAINER_TOO_LONG",
            Self::DuplicateKey => "DUPLICATE_KEY",
            Self::UnsortedKeys => "UNSORTED_KEYS",
            Self::TrailingBytes => "TRAILING_BYTES",
            Self::NotAMap => "NOT_A_MAP",
            Self::UnknownKey => "UNKNOWN_KEY",
        }
    }
}

/// An encoding failure.
///
/// The types of [`Value`](crate::Value) rule out `KEY_TYPE_FORBIDDEN`, `UNSUPPORTED_TYPE`,
/// `INT_OUT_OF_RANGE` and `INVALID_UTF8`, so they do not occur here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncodeError {
    /// String longer than `max_string_len`.
    StringTooLong,
    /// Container nested deeper than `max_depth`.
    DepthExceeded,
    /// Container with more than `max_items` elements or pairs.
    ContainerTooLong,
    /// Map with two equal keys.
    DuplicateKey,
    /// The output is longer than `max_input_len`.
    OutputTooLong,
}

impl EncodeError {
    /// The code of the profile.
    pub const fn code(self) -> &'static str {
        match self {
            Self::StringTooLong => "STRING_TOO_LONG",
            Self::DepthExceeded => "DEPTH_EXCEEDED",
            Self::ContainerTooLong => "CONTAINER_TOO_LONG",
            Self::DuplicateKey => "DUPLICATE_KEY",
            Self::OutputTooLong => "OUTPUT_TOO_LONG",
        }
    }
}

impl fmt::Display for EncodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for EncodeError {}

/// A failure to read the value notation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotationError {
    /// The text is not in the notation. This is a setup error without a code.
    Malformed,
    /// Integer outside -2^64 to 2^64 - 1.
    IntOutOfRange,
    /// Text that is not valid UTF-8.
    InvalidUtf8,
    /// Map key that is not an integer or a text string.
    KeyTypeForbidden,
}

impl NotationError {
    /// The code of the profile, or `None` for malformed text.
    pub const fn code(self) -> Option<&'static str> {
        match self {
            Self::Malformed => None,
            Self::IntOutOfRange => Some("INT_OUT_OF_RANGE"),
            Self::InvalidUtf8 => Some("INVALID_UTF8"),
            Self::KeyTypeForbidden => Some("KEY_TYPE_FORBIDDEN"),
        }
    }
}

impl fmt::Display for NotationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code().unwrap_or("malformed value notation"))
    }
}

impl std::error::Error for NotationError {}

/// A limit above its legal range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LimitsError {
    /// `max_input_len` is above 2^31 - 1.
    MaxInputLen,
    /// `max_depth` is above 128.
    MaxDepth,
    /// `max_items` is above 2^31 - 1.
    MaxItems,
    /// `max_string_len` is above 2^31 - 1.
    MaxStringLen,
}

impl fmt::Display for LimitsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::MaxInputLen => "max_input_len is out of range",
            Self::MaxDepth => "max_depth is out of range",
            Self::MaxItems => "max_items is out of range",
            Self::MaxStringLen => "max_string_len is out of range",
        })
    }
}

impl std::error::Error for LimitsError {}
