//! Caller-chosen limits.

use crate::error::LimitsError;

/// Largest legal value of the three length limits, 2^31 - 1.
pub const MAX_LENGTH_LIMIT: usize = 0x7fff_ffff;

/// Largest legal `max_depth`. It bounds the recursion of the codec.
pub const MAX_DEPTH_LIMIT: usize = 128;

/// The four limits of the profile. There is no `Default`: the caller has to choose.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    max_input_len: usize,
    max_depth: usize,
    max_items: usize,
    max_string_len: usize,
}

impl Limits {
    /// Creates a set of limits. A value equal to a limit is accepted by the codec; zero is legal.
    ///
    /// # Errors
    ///
    /// Names the first limit, in argument order, that is above its legal range.
    pub const fn new(
        max_input_len: usize,
        max_depth: usize,
        max_items: usize,
        max_string_len: usize,
    ) -> Result<Self, LimitsError> {
        if max_input_len > MAX_LENGTH_LIMIT {
            return Err(LimitsError::MaxInputLen);
        }
        if max_depth > MAX_DEPTH_LIMIT {
            return Err(LimitsError::MaxDepth);
        }
        if max_items > MAX_LENGTH_LIMIT {
            return Err(LimitsError::MaxItems);
        }
        if max_string_len > MAX_LENGTH_LIMIT {
            return Err(LimitsError::MaxStringLen);
        }
        Ok(Self {
            max_input_len,
            max_depth,
            max_items,
            max_string_len,
        })
    }

    /// Bytes of input to decode, or of output from encode.
    pub const fn max_input_len(&self) -> usize {
        self.max_input_len
    }

    /// Nested containers. A top-level container has depth 1.
    pub const fn max_depth(&self) -> usize {
        self.max_depth
    }

    /// Elements of one array, or pairs of one map.
    pub const fn max_items(&self) -> usize {
        self.max_items
    }

    /// Bytes of one byte or text string.
    pub const fn max_string_len(&self) -> usize {
        self.max_string_len
    }
}
