//! Byte accounting for [`crate::ResourceLimits::max_input_bytes`].
//!
//! One budget covers every caller string of one operation. A string costs its
//! UTF-8 length and an empty string costs one byte, the same rule as the C ABI,
//! so a given input is within the limit on every binding or on none.

use crate::error::{SdkError, SdkErrorCode};
use crate::types::ClientHandle;

/// Budget cost of one string.
pub(crate) fn cost(s: &str) -> usize {
    s.len().max(1)
}

/// Remaining byte allowance for the operation in progress.
pub(crate) struct ByteBudget {
    remaining: usize,
}

impl ByteBudget {
    pub(crate) fn new(handle: &ClientHandle) -> Self {
        Self {
            remaining: handle.max_input_bytes,
        }
    }

    /// Charge one caller string.
    pub(crate) fn charge(&mut self, s: &str) -> Result<(), SdkError> {
        self.charge_cost(cost(s))
    }

    /// Charge an already computed cost.
    pub(crate) fn charge_cost(&mut self, cost: usize) -> Result<(), SdkError> {
        self.remaining = self.remaining.checked_sub(cost).ok_or(SdkError::new(
            SdkErrorCode::InvalidInput,
            "input exceeds configured max_input_bytes",
        ))?;
        Ok(())
    }
}
