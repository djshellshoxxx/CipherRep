//! Flags, requests and exit codes of the line tool. The vectors cover the codec replies.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::{flags, run_tool};

const LIMITS: [usize; 4] = [65536, 32, 1024, 65536];

fn replies(input: &[u8]) -> String {
    let output = run_tool(&flags(LIMITS), input);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    String::from_utf8(output.stdout).unwrap()
}

#[test]
fn answers_in_order_and_accepts_a_missing_last_line_end() {
    assert_eq!(replies(b""), "");
    assert_eq!(
        replies(b"V\nS\t\nS\t00ff\nD\t\nD\ta1616b80\nE\tb\nK\t[ i1 ]\ta10100"),
        "OK\trust\t-\nOK\t-\nOK\t-\nERR\tTRUNCATED\t0\nOK\t{ t6b [ ] }\ta1616b80\nOK\t40\nOK\n"
    );
}

#[test]
fn limits_do_not_apply_to_digests_and_allowed_keys() {
    let output = run_tool(
        &flags([1, 0, 0, 0]),
        b"S\t000000\nK\t[ i1 t6161 ]\t00\nD\t00\nD\t60\nE\t[ ]\n",
    );
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(
        String::from_utf8(output.stdout).unwrap(),
        "OK\t-\nERR\tNOT_A_MAP\t0\nOK\ti0\t00\nOK\tt\t60\nERR\tDEPTH_EXCEEDED\t-\n"
    );
}

#[test]
fn rejects_malformed_requests() {
    let requests: [&[u8]; 24] = [
        b"\n",
        b"V\n\nV\n",
        b"V\r\n",
        b"V\t\n",
        b"v\n",
        b"X\t00\n",
        b"D\n",
        b"D\t0\n",
        b"D\t0A\n",
        b"D\t0g\n",
        b"D\t00\r\n",
        b"D\t00 \n",
        b"D\t00\t00\n",
        b"D\t\xff\n",
        b"S\t0\n",
        b"E\n",
        b"E\t\n",
        b"E\ti1\r\n",
        b"K\t[ i1 ]\n",
        b"K\ti1\ta0\n",
        b"K\t{ i1 i2 }\ta0\n",
        b"K\t[ b00 ]\ta0\n",
        b"K\t[ tff ]\ta0\n",
        b"K\t[ i18446744073709551616 ]\ta0\n",
    ];
    for request in requests {
        let output = run_tool(&flags(LIMITS), request);
        let shown = request.escape_ascii();
        assert_eq!(output.status.code(), Some(2), "{shown}");
        assert!(!output.stderr.is_empty(), "{shown}");
    }
}

#[test]
fn checks_flags_before_reading() {
    let good = flags(LIMITS);
    let mut reordered = good.clone();
    reordered.rotate_left(2);
    assert_eq!(run_tool(&reordered, b"").status.code(), Some(0));
    for legal in [[0; 4], [2_147_483_647, 128, 2_147_483_647, 2_147_483_647]] {
        assert_eq!(run_tool(&flags(legal), b"").status.code(), Some(0));
    }

    let mut bad: Vec<Vec<String>> = vec![
        Vec::new(),
        good.iter().take(6).cloned().collect(),
        good.iter().take(7).cloned().collect(),
        [good.clone(), vec!["--max-depth".into(), "32".into()]].concat(),
        [good.clone(), vec!["extra".into()]].concat(),
        flags([2_147_483_648, 0, 0, 0]),
        flags([0, 129, 0, 0]),
        flags([0, 0, 2_147_483_648, 0]),
        flags([0, 0, 0, 2_147_483_648]),
    ];
    for number in [
        "",
        "+1",
        "-1",
        "-0",
        "01",
        "00",
        "1.0",
        " 1",
        "99999999999999999999999",
    ] {
        let mut args = good.clone();
        *args.last_mut().unwrap() = number.into();
        bad.push(args);
    }
    let mut joined: Vec<String> = good.iter().skip(2).cloned().collect();
    joined.push("--max-input-len=1".into());
    bad.push(joined);
    for args in bad {
        let output = run_tool(&args, b"V\n");
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert!(output.stdout.is_empty(), "{args:?}");
        assert!(!output.stderr.is_empty(), "{args:?}");
    }
}
