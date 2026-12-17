// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The plugin's wire, byte for byte: the golden transcript (`wire_golden.txt`) of every crossing core makes into this
//! image (describe, check, open, every outbound: each style over the own credential read through a NEED and over
//! the caller's lent credential, each credential that cannot be presented, a refused config) was recorded from
//! the image before its port to the typed interface, and the image must answer exactly it. A changed byte fails
//! here with the transcript.

mod golden;

use busbar_plugin_sdk::auth::tag as atag;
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
