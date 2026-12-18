// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The plugin's wire, byte for byte: the golden transcript (`wire_golden.txt`) of every crossing core makes into this
//! image (describe, check, open, every outbound: each style over the own credential read through a NEED and over
//! the caller's lent credential, each credential that cannot be presented, a refused config) was recorded from
//! the image before its port to the typed interface, and the image must answer exactly it. A changed byte fails
//! here with the transcript.

mod golden;

use busbar_plugin_sdk::auth::tag as atag;
use busbar_plugin_sdk::host::level;
use busbar_plugin_sdk::need::{need_status, op};
use busbar_plugin_sdk::records::{Reply, Writer};
use golden::{need_res, AuthCall};

/// One outbound request: its method and URL, and the caller credential lines core lends.
fn request(lent: &[(&str, &[u8])]) -> AuthCall {
    let mut r = Reply::new();
    r.put_text(atag::O_METHOD, "POST").expect("a record");
    r.put_text(atag::O_URL, "https://api.example/v1/x?y=1")
        .expect("a record");
    for (name, value) in lent {
        r.put_pair(atag::O_CALLER_CRED, name, value)
            .expect("a record");
    }
    AuthCall::Outbound(r.as_bytes().to_vec())
}

fn secret(value: &'static [u8]) -> impl FnMut(&[u8]) -> Vec<u8> {
    move |_| need_res(op::SECRET, 0, 0, value, &[])
}

#[test]
fn the_wire_is_the_recorded_golden() {
    let plugin = &busbar_auth_header::PLUGIN;
    let calls = [
        request(&[]),
        request(&[("authorization", b"Bearer caller-tok")]),
        request(&[("authorization", b"bearer caller-tok")]),
        request(&[("x-api-key", b"caller-key")]),
        request(&[("authorization", b"Bearer \xff\xfe")]),
        request(&[("x-api-key", b"bad\nkey")]),
    ];
    let mut wire = String::new();
    for settings in [
        br#"{"style":"bearer","credential":{"$secret":1}}"#.as_slice(),
        br#"{"style":"api-key","credential":{"$secret":2}}"#,
        br#"{"style":"api-key","credential":{"$secret":2},"settings":{"header":"X-Own-Key","own":{"header":"X-Mine","trim_start":true},"passthrough":{"header":"x-api-key"}}}"#,
        br#"{"style":"query-key","credential":{"$secret":3}}"#,
        br#"{"style":"query-key","credential":{"$secret":3},"settings":{"param":"token"}}"#,
        br#"{"style":"basic","credential":{"$secret":4},"settings":{"user":"svc"}}"#,
        br#"{"style":"bearer"}"#,
        br#"{"style":"api-key","credential":{"$secret":2},"settings":{"protocol":"http","header":"x-key"}}"#,
    ] {
        wire += &golden::auth(plugin, settings, &calls, secret(b"sk-live-1"));
    }
    let one = &calls[..1];
    let bearer = br#"{"style":"bearer","credential":{"$secret":1}}"#;
    wire += &golden::auth(plugin, bearer, one, secret(b""));
    wire += &golden::auth(plugin, bearer, one, secret(b"sk\nbad"));
    wire += &golden::auth(plugin, bearer, one, secret(b"\xff\xfe"));
    wire += &golden::auth(plugin, bearer, one, |_| {
        need_res(op::SECRET, need_status::DENIED, 0, b"", &[])
    });
    for refused in [
        br#"{"style":"nope"}"#.as_slice(),
        br#"{"style":"bearer","extra":1}"#,
        br#"{"credential":{"$secret":1}}"#,
        br#"{"style":"basic"}"#,
        br#"{"style":"basic","settings":{"user":"u","other":1}}"#,
        br#"{"style":"api-key","settings":{"header":"host"}}"#,
        br#"{"style":"bearer","settings":[1]}"#,
        br#"{"style":"query-key","settings":{"param":""}}"#,
        br#"not json"#,
    ] {
        wire += &golden::auth(plugin, refused, &[], |_| Vec::new());
    }
    assert!(
        wire == std::hint::black_box(include_str!("wire_golden.txt")),
        "the wire moved; this image answers:\n<<<GOLDEN\n{wire}GOLDEN>>>"
    );
}

#[test]
fn multiple_caller_credential_lines_present_only_the_first() {
    let plugin = &busbar_auth_header::PLUGIN;
    let settings = br#"{"style":"api-key","settings":{"header":"x-api-key"}}"#;
    let two_lines = [request(&[
        ("x-api-key", b"first-valid"),
        ("x-api-key", b"bad\nsecond"),
    ])];
    let one_line = [request(&[("x-api-key", b"first-valid")])];
    assert_eq!(
        golden::auth(plugin, settings, &two_lines, secret(b"")),
        golden::auth(plugin, settings, &one_line, secret(b"")),
    );
}

/// The reverse order: an unpresentable FIRST line refuses the call even when a later line is valid. The plugin
/// presents the first line lent, never the first presentable one, so the call fails closed exactly as it does with
/// the unpresentable line alone, and never forwards the valid second line.
#[test]
fn an_unpresentable_first_caller_line_refuses_the_call_though_a_later_one_is_valid() {
    let plugin = &busbar_auth_header::PLUGIN;
    let settings = br#"{"style":"api-key","settings":{"header":"x-api-key"}}"#;
    let bad_first = [request(&[
        ("x-api-key", b"bad\nfirst"),
        ("x-api-key", b"second-valid"),
    ])];
    let bad_only = [request(&[("x-api-key", b"bad\nfirst")])];
    let valid_only = [request(&[("x-api-key", b"second-valid")])];
    let refused = golden::auth(plugin, settings, &bad_first, secret(b""));
    assert_eq!(
        refused,
        golden::auth(plugin, settings, &bad_only, secret(b""))
    );
    assert_ne!(
        refused,
        golden::auth(plugin, settings, &valid_only, secret(b""))
    );
}

/// The lines carrying a declared error number (the 4030/4032/4033 diagnostics).
fn numbered(lines: Vec<golden::Logged>) -> Vec<golden::Logged> {
    lines
        .into_iter()
        .filter(|(_, error, _)| *error != 0)
        .collect()
}

/// `outbound` LOGS the diagnostic of a credential it cannot present (WARN, its declared number, the field and the
/// reason, never credential bytes), for the own credential and the caller's alike, and logs none for a call it
/// serves; `open` logs the one INFO line for a dropped 1.5.5 `protocol` (the dry-run `check` logs nothing).
#[test]
fn refused_calls_log_their_diagnostic_and_a_dropped_protocol_its_info_line() {
    let plugin = &busbar_auth_header::PLUGIN;
    let bearer = br#"{"style":"bearer","credential":{"$secret":1}}"#;
    let one = [request(&[])];

    let (_, served) = golden::logged(|| golden::auth(plugin, bearer, &one, secret(b"sk-live-1")));
    let served = numbered(served);
    assert!(
        served.is_empty(),
        "a served call logs no diagnostic: {served:?}"
    );

    let (_, own_bad_byte) =
        golden::logged(|| golden::auth(plugin, bearer, &one, secret(b"sk\nbad")));
    assert_eq!(
        numbered(own_bad_byte),
        [(
            level::WARN,
            4033_u32,
            "authorization credential contains invalid header bytes (ASCII control character); refusing the call. header=authorization".to_owned()
        )]
    );

    let (_, own_not_utf8) =
        golden::logged(|| golden::auth(plugin, bearer, &one, secret(b"\xff\xfe")));
    assert_eq!(
        numbered(own_not_utf8),
        [(
            level::WARN,
            4033_u32,
            "authorization credential contains invalid header bytes (not valid UTF-8); refusing the call. header=authorization".to_owned()
        )]
    );

    let api_key = br#"{"style":"api-key","settings":{"header":"x-api-key"}}"#;
    let caller_bad = [request(&[("x-api-key", b"bad\nkey")])];
    let (_, caller) = golden::logged(|| golden::auth(plugin, api_key, &caller_bad, secret(b"")));
    assert_eq!(
        numbered(caller),
        [(
            level::WARN,
            4032_u32,
            "egress credential contains invalid header bytes (ASCII control character); refusing the call. header=x-api-key".to_owned()
        )]
    );

    let dropped: golden::Logged = (
        level::INFO,
        0,
        "settings.protocol: not a setting of any header style; dropped".to_owned(),
    );
    let legacy = br#"{"style":"api-key","credential":{"$secret":2},"settings":{"protocol":"http","header":"x-key"}}"#;
    let (check, open) = golden::opening_logs(plugin, legacy);
    assert!(!check.contains(&dropped), "check: {check:?}");
    assert_eq!(
        open.iter().filter(|line| **line == dropped).count(),
        1,
        "open: {open:?}"
    );
    let current =
        br#"{"style":"api-key","credential":{"$secret":2},"settings":{"header":"x-key"}}"#;
    let (check, open) = golden::opening_logs(plugin, current);
    assert!(!check.contains(&dropped), "check: {check:?}");
    assert!(!open.contains(&dropped), "open: {open:?}");
}
