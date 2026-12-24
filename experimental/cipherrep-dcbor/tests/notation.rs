//! Value notation: syntax, conversion order and nesting.
#![allow(clippy::unwrap_used)]

use cipherrep_dcbor::notation::{format_value, parse_hex, parse_keys, parse_value};
use cipherrep_dcbor::{Key, NotationError, Value};

fn nested(depth: usize) -> String {
    format!("{}i0{}", "[ ".repeat(depth), " ]".repeat(depth))
}

#[test]
fn reads_and_writes_every_kind() {
    let text = "{ i1 [ T N F ] t6b b00ff i-18446744073709551616 { } t i-1 }";
    let value = Value::Map(vec![
        (
            Key::Uint(1),
            Value::Array(vec![Value::Bool(true), Value::Null, Value::Bool(false)]),
        ),
        (Key::Text("k".into()), Value::Bytes(vec![0, 255])),
        (Key::Nint(u64::MAX), Value::Map(Vec::new())),
        (Key::Text(String::new()), Value::Nint(0)),
    ]);
    assert_eq!(parse_value(text).as_ref(), Ok(&value));
    assert_eq!(format_value(&value), text);
}

#[test]
fn rejects_malformed_text() {
    for text in [
        "",
        " ",
        " i0",
        "i0 ",
        "i0 i0",
        "i",
        "i-",
        "i-0",
        "i00",
        "i01",
        "i-01",
        "i+1",
        "i--1",
        "i1.0",
        "i\u{661}",
        "I0",
        "x",
        "t0",
        "b0A",
        "b0g",
        "true",
        "[",
        "]",
        "[ i0",
        "[ i0 }",
        "[  ]",
        "[]",
        "[ ] ]",
        "{ i0 }",
        "{ i0 i0 i0 }",
        "{ i0 ] }",
        "{ } }",
        "T\r",
    ] {
        assert_eq!(parse_value(text), Err(NotationError::Malformed), "{text:?}");
    }
}

#[test]
fn syntax_is_checked_before_conversion() {
    for text in [
        "[ i18446744073709551616 i01 ]",
        "[ tff",
        "{ b00 i0 b01 }",
        "[ tff ] ]",
    ] {
        assert_eq!(parse_value(text), Err(NotationError::Malformed), "{text}");
    }
    for (text, error) in [
        ("{ [ tff ] i0 }", NotationError::KeyTypeForbidden),
        ("{ i0 tff b i0 }", NotationError::InvalidUtf8),
        ("{ tff i99999999999999999999 }", NotationError::InvalidUtf8),
        (
            "[ i-18446744073709551617 tff ]",
            NotationError::IntOutOfRange,
        ),
    ] {
        assert_eq!(parse_value(text), Err(error), "{text}");
    }
}

#[test]
fn long_integers_are_out_of_range_not_malformed() {
    for sign in ["", "-"] {
        let text = format!("i{sign}1{}", "0".repeat(5000));
        assert_eq!(parse_value(&text), Err(NotationError::IntOutOfRange));
    }
}

#[test]
fn nesting_ends_at_256() {
    let deepest = nested(256);
    assert_eq!(format_value(&parse_value(&deepest).unwrap()), deepest);
    assert_eq!(parse_value(&nested(257)), Err(NotationError::Malformed));
    // Far deeper text stops at the limit instead of using up the stack.
    assert_eq!(parse_value(&nested(1 << 20)), Err(NotationError::Malformed));
}

#[test]
fn key_arrays_and_hex() {
    assert_eq!(parse_keys("[ ]"), Ok(Vec::new()));
    assert_eq!(
        parse_keys("[ i1 i-1 t61 i1 ]"),
        Ok(vec![
            Key::Uint(1),
            Key::Nint(0),
            Key::Text("a".into()),
            Key::Uint(1)
        ])
    );
    for text in ["", "i1", "{ i1 i1 }", "[ T ]", "[ [ ] ]", "[ tff ]", "[ i1"] {
        assert_eq!(parse_keys(text), Err(NotationError::Malformed), "{text:?}");
    }
    assert_eq!(parse_hex(""), Ok(Vec::new()));
    assert_eq!(parse_hex("00af"), Ok(vec![0x00, 0xaf]));
    for text in ["0", "AF", "0x00", "0 ", "\u{e9}"] {
        assert_eq!(parse_hex(text), Err(NotationError::Malformed), "{text:?}");
    }
}
