//! Test-only deterministic RNG helper for Known-Answer Tests (KATs) and reproducible tests.
//!
//! NEVER use deterministic seeded RNGs in production cryptographic code!

use rand_core::{CryptoRng, Error, RngCore};
use sha2::{Digest, Sha256};

/// Deterministic SHA-256 counter-mode PRNG strictly for reproducible unit/integration tests.
pub struct DeterministicTestRng {
    seed: [u8; 32],
    counter: u64,
    buffer: [u8; 32],
    cursor: usize,
}

impl DeterministicTestRng {
    /// Creates a deterministic test RNG from a fixed 32-byte seed.
    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self {
            seed,
            counter: 0,
            buffer: [0u8; 32],
            cursor: 32,
        }
    }

    fn refill(&mut self) {
        let mut hasher = Sha256::new();
        hasher.update(b"cipherrep.test-only.deterministic-rng.v0");
        hasher.update(self.seed);
        hasher.update(self.counter.to_be_bytes());
        let digest = hasher.finalize();
        self.buffer.copy_from_slice(digest.as_slice());
        self.counter = self.counter.wrapping_add(1);
        self.cursor = 0;
    }
}

impl RngCore for DeterministicTestRng {
    fn next_u32(&mut self) -> u32 {
        let mut bytes = [0u8; 4];
        self.fill_bytes(&mut bytes);
        u32::from_le_bytes(bytes)
    }

    fn next_u64(&mut self) -> u64 {
        let mut bytes = [0u8; 8];
        self.fill_bytes(&mut bytes);
        u64::from_le_bytes(bytes)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for slot in dest.iter_mut() {
            if self.cursor >= self.buffer.len() {
                self.refill();
            }
            if let Some(&b) = self.buffer.get(self.cursor) {
                *slot = b;
            }
            self.cursor += 1;
        }
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

// Marker trait implemented strictly for deterministic test harnesses.
impl CryptoRng for DeterministicTestRng {}
