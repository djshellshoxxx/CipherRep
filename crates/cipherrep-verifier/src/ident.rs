//! Typed scalar inputs: non-empty opaque identifiers and non-negative time ticks.

/// Non-empty opaque identifier. Compared exactly (no case folding, trimming or
/// Unicode normalization). Spec: spec/identifiers-and-policy.md (provisional).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Identifier<'a>(&'a str);

impl<'a> Identifier<'a> {
    /// Wrap a string; `None` when it is empty.
    #[must_use]
    pub fn new(value: &'a str) -> Option<Self> {
        if value.is_empty() {
            None
        } else {
            Some(Self(value))
        }
    }

    /// The exact underlying string.
    #[must_use]
    pub fn as_str(self) -> &'a str {
        self.0
    }
}

/// Non-negative time tick. Time unit is undecided (spec decision D4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Instant(i64);

impl Instant {
    /// Wrap a tick; `None` when negative.
    #[must_use]
    pub fn new(ticks: i64) -> Option<Self> {
        if ticks >= 0 { Some(Self(ticks)) } else { None }
    }

    /// The tick value (always non-negative).
    #[must_use]
    pub fn get(self) -> i64 {
        self.0
    }
}
