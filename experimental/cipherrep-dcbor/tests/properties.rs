//! Seeded property tests for the Properties section of `PROFILE.md`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use cipherrep_dcbor::{
    DecodeErrorKind, EncodeError, Key, Limits, LimitsError, Value, decode, encode,
};

/// Deterministic SplitMix64 generator, for repeatable tests only.
struct SplitMix64(u64);

impl SplitMix64 {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, bound: usize) -> usize {
        (self.next() % bound as u64) as usize
    }

    /// An integer of random width, so that every head size occurs.
    fn integer(&mut self) -> u64 {
        let shift = self.below(64);
        self.next() >> shift
    }

    fn text(&mut self) -> String {
        const CHARS: [char; 8] = [
            'a',
            'z',
            '\0',
            '\u{e9}',
            '\u{feff}',
            '\u{ffff}',
            '\u{10000}',
            'B',
        ];
        (0..self.below(12)).map(|_| CHARS[self.below(8)]).collect()
    }

    fn key(&mut self) -> Key {
        match self.below(3) {
            0 => Key::Uint(self.integer()),
            1 => Key::Nint(self.integer()),
            _ => Key::Text(self.text()),
        }
    }

    fn value(&mut self, depth: usize) -> Value {
        match self.below(if depth == 0 { 7 } else { 11 }) {
            0 => Value::Uint(self.integer()),
            1 => Value::Nint(self.integer()),
            2 => Value::Bytes((0..self.below(30)).map(|_| self.next() as u8).collect()),
            3 => Value::Text(self.text()),
            4 => Value::Bool(true),
            5 => Value::Bool(false),
            6 => Value::Null,
            7 | 8 => Value::Array((0..self.below(5)).map(|_| self.value(depth - 1)).collect()),
            _ => {
                let mut entries: Vec<(Key, Value)> = Vec::new();
                for _ in 0..self.below(5) {
                    let key = self.key();
                    if entries.iter().all(|(other, _)| *other != key) {
                        entries.push((key, self.value(depth - 1)));
                    }
                }
                Value::Map(entries)
            }
        }
    }

    /// Reorders the entries of every map in `value`.
    fn shuffle(&mut self, value: &mut Value) {
        match value {
            Value::Array(items) => items.iter_mut().for_each(|item| self.shuffle(item)),
            Value::Map(entries) => {
                for i in (1..entries.len()).rev() {
                    entries.swap(i, self.below(i + 1));
                }
                entries.iter_mut().for_each(|(_, item)| self.shuffle(item));
            }
            _ => {}
        }
    }
}

fn limits() -> Limits {
    Limits::new(1 << 20, 32, 1024, 1024).unwrap()
}

/// Sorts map entries by the bytewise order of a key written out by hand.
fn sort_maps(value: &mut Value) {
    match value {
        Value::Array(items) => items.iter_mut().for_each(sort_maps),
        Value::Map(entries) => {
            entries.sort_by_key(|(key, _)| match key {
                Key::Uint(n) => (0, *n, String::new()),
                Key::Nint(n) => (1, *n, String::new()),
                Key::Text(text) => (3, text.len() as u64, text.clone()),
            });
            entries.iter_mut().for_each(|(_, item)| sort_maps(item));
        }
        _ => {}
    }
}

#[test]
fn random_values_round_trip() {
    let limits = limits();
    let mut random = SplitMix64(0x6463_626f_7201);
    for _ in 0..4000 {
        let mut value = random.value(5);
        let bytes = encode(&value, &limits).unwrap();

        let mut shuffled = value.clone();
        random.shuffle(&mut shuffled);
        assert_eq!(encode(&shuffled, &limits).as_deref(), Ok(&bytes[..]));

        sort_maps(&mut value);
        assert_eq!(decode(&bytes, &limits).as_ref(), Ok(&value));

        for end in 0..bytes.len() {
            let error = decode(&bytes[..end], &limits).unwrap_err();
            assert_eq!(error.kind, DecodeErrorKind::Truncated, "{bytes:02x?} {end}");
        }
        let mut longer = bytes.clone();
        longer.push(random.next() as u8);
        let error = decode(&longer, &limits).unwrap_err();
        assert_eq!(error.kind, DecodeErrorKind::TrailingBytes);
        assert_eq!(error.offset, bytes.len());
    }
}

#[test]
fn accepted_mutations_are_canonical() {
    let limits = limits();
    let mut random = SplitMix64(0x6463_626f_7202);
    let mut accepted = 0;
    for _ in 0..40_000 {
        let value = random.value(4);
        let mut bytes = encode(&value, &limits).unwrap();
        for _ in 0..=random.below(3) {
            let at = random.below(bytes.len());
            match random.below(3) {
                0 => bytes[at] = random.next() as u8,
                1 => bytes[at] ^= 1 << random.below(8),
                _ => bytes.insert(at, random.next() as u8),
            }
        }
        match decode(&bytes, &limits) {
            Ok(value) => {
                accepted += 1;
                assert_eq!(encode(&value, &limits).as_deref(), Ok(&bytes[..]));
            }
            Err(error) => assert!(error.offset <= bytes.len(), "{bytes:02x?}"),
        }
    }
    assert!(accepted > 0);
}

#[test]
fn all_inputs_of_one_and_two_bytes() {
    let limits = limits();
    let mut accepted = [0; 3];
    let mut check = |bytes: &[u8]| {
        if let Ok(value) = decode(bytes, &limits) {
            assert_eq!(encode(&value, &limits).as_deref(), Ok(bytes));
            accepted[bytes.len()] += 1;
        }
    };
    for first in 0..=u8::MAX {
        check(&[first]);
        for second in 0..=u8::MAX {
            check(&[first, second]);
        }
    }
    // One byte: 24 + 24 integers, 4 empty strings and containers, false, true, null.
    // Two bytes: 232 + 232 integers, 256 byte strings, 128 texts, 55 arrays of one item.
    assert_eq!(accepted, [0, 55, 903]);
}

#[test]
fn deepest_legal_nesting() {
    let limits = Limits::new(4096, 128, 1, 0).unwrap();
    let array = |inner: Value| Value::Array(vec![inner]);
    let map = |inner: Value| Value::Map(vec![(Key::Uint(0), inner)]);
    let wrap =
        |layer: &dyn Fn(Value) -> Value, times| (0..times).fold(Value::Null, |v, _| layer(v));

    let arrays = wrap(&array, 128);
    let bytes = [&[0x81; 128][..], &[0xf6]].concat();
    assert_eq!(encode(&arrays, &limits).as_deref(), Ok(&bytes[..]));
    assert_eq!(decode(&bytes, &limits), Ok(arrays));

    let maps = wrap(&map, 128);
    let bytes = [&[0xa1, 0x00].repeat(128)[..], &[0xf6]].concat();
    assert_eq!(encode(&maps, &limits).as_deref(), Ok(&bytes[..]));
    assert_eq!(decode(&bytes, &limits), Ok(maps));

    let error = decode(&[0x81; 4096], &limits).unwrap_err();
    assert_eq!(
        (error.kind, error.offset),
        (DecodeErrorKind::DepthExceeded, 128)
    );
    assert_eq!(
        encode(&wrap(&array, 129), &limits),
        Err(EncodeError::DepthExceeded)
    );
}

#[test]
fn legal_values_of_the_limits() {
    const LENGTH: usize = 2_147_483_647;
    assert!(Limits::new(0, 0, 0, 0).is_ok());
    assert!(Limits::new(LENGTH, 128, LENGTH, LENGTH).is_ok());
    assert_eq!(
        Limits::new(LENGTH + 1, 0, 0, 0),
        Err(LimitsError::MaxInputLen)
    );
    assert_eq!(Limits::new(0, 129, 0, 0), Err(LimitsError::MaxDepth));
    assert_eq!(Limits::new(0, 0, LENGTH + 1, 0), Err(LimitsError::MaxItems));
    assert_eq!(
        Limits::new(0, 0, 0, LENGTH + 1),
        Err(LimitsError::MaxStringLen)
    );
}

#[test]
fn zero_limits_still_accept_scalars() {
    let limits = Limits::new(1, 0, 0, 0).unwrap();
    for byte in [0x00, 0x20, 0x40, 0x60, 0xf4, 0xf5, 0xf6] {
        let value = decode(&[byte], &limits).unwrap();
        assert_eq!(encode(&value, &limits).as_deref(), Ok(&[byte][..]));
    }
    let nothing = Limits::new(0, 0, 0, 0).unwrap();
    assert_eq!(
        decode(&[], &nothing).unwrap_err().kind,
        DecodeErrorKind::Truncated
    );
    assert_eq!(
        decode(&[0], &nothing).unwrap_err().kind,
        DecodeErrorKind::InputTooLong
    );
    assert_eq!(
        encode(&Value::Null, &nothing),
        Err(EncodeError::OutputTooLong)
    );
}
