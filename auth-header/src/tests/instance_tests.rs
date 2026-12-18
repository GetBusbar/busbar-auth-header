// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE INSTANCE over its pure parts: the config judgement (`Header::from_config`, shared by `check`
//! and `open`) and the whole `outbound` answer (`answer`, over a real `Reply`), both credential
//! modes. The Need-driven call and describe/open/close run through the plugin crate's wire golden
//! (`tests/wire_golden.rs`) and the conformance cases (`testing/conformance/cases.toml`).

use super::*;

use crate::cold::diag;
use crate::present as style;

/// A raised diagnostic, worded: its error number and its line.
#[derive(Debug)]
struct Raised {
    number: u16,
    text: String,
}

/// One failed answer, with its refusal and worded diagnostic (if any).
#[derive(Debug)]
struct Failed {
    fail: Fail,
    raised: Option<Raised>,
}

/// Word a raised diagnostic as the call logs it.
fn worded(h: &Header, raised: super::Raised<'_>) -> Option<Raised> {
    raised.map(|(presentation, cause)| {
        let (number, text) = crate::cold::line(&h.binding, presentation, cause);
        Raised { number, text }
    })
}

/// One answer, decoded: the fields it presented as `(tag, name, value)` and its facts.
#[derive(Debug, PartialEq, Eq)]
struct Decoded {
    fields: Vec<(u16, String, String)>,
    facts: Vec<(u32, u64)>,
}

/// The answer to `source`, collected as its puts, or the refusal and diagnostic it raised.
#[allow(clippy::result_large_err)]
fn run<'a>(
    binding: &'a crate::present::Binding,
    source: Source<'_>,
) -> Result<Decoded, (Decoded, AnswerError<'a>)> {
    let mut decoded = Decoded {
        fields: Vec::new(),
        facts: Vec::new(),
    };
    match answer(binding, source, |put| {
        match put {
            Put::Header(name, value) => decoded.fields.push((SET_HEADER, name.into(), text(value))),
            Put::Query(name, value) => decoded.fields.push((SET_QUERY, name.into(), text(value))),
            Put::CacheS(seconds) => decoded.facts.push((CACHE_S, seconds)),
        }
        Ok(())
    }) {
        Ok(()) => Ok(decoded),
        Err(err) => Err((decoded, err)),
    }
}

fn text(value: &[u8]) -> String {
    String::from_utf8(value.to_vec()).expect("a header value is text")
}

const SET_HEADER: u16 = 1;
const SET_QUERY: u16 = 2;
const CACHE_S: u32 = 1;

fn header(style: &str, settings: &str) -> Header {
    let config = format!(r#"{{"style":"{style}","settings":{settings}}}"#);
    Header::from_config(config.as_bytes()).expect("the instance opens")
}

fn refusal(config: &str) -> (u32, String) {
    let fail = Header::from_config(config.as_bytes())
        .map(|_| ())
        .expect_err("the config is refused");
    (fail.code(), fail.text().to_string())
}

fn own(h: &Header, credential: &[u8]) -> Result<Decoded, Failed> {
    run(&h.binding, Source::Own(credential)).map_err(|(decoded, err)| {
        assert!(
            decoded.fields.is_empty(),
            "a refused own credential must never emit auth fields: {decoded:?}"
        );
        Failed {
            fail: err.fail,
            raised: worded(h, err.raised),
        }
    })
}

fn lent_result(h: &Header, name: &str, value: &[u8]) -> Result<Decoded, Failed> {
    let source = Source::Caller {
        header: name,
        value,
    };
    run(&h.binding, source).map_err(|(decoded, err)| {
        assert!(
            decoded.fields.is_empty(),
            "a refused caller credential must never emit auth fields: {decoded:?}"
        );
        Failed {
            fail: err.fail,
            raised: worded(h, err.raised),
        }
    })
}

fn lent(h: &Header, name: &str, value: &[u8]) -> Decoded {
    lent_result(h, name, value).expect("a valid lent credential is answered")
}

const CACHE_ZERO: (u32, u64) = (CACHE_S, 0);

/// Every style presents its own credential and states `F_CACHE_S = 0`.
#[test]
fn each_style_presents_the_own_credential_and_states_cache_zero() {
    let cases = [
        (
            style::BEARER,
            "{}",
            SET_HEADER,
            "authorization",
            "Bearer sk-1",
        ),
        (
            style::API_KEY,
            r#"{"header":"x-api-key"}"#,
            SET_HEADER,
            "x-api-key",
            "sk-1",
        ),
        (
            style::QUERY_KEY,
            r#"{"param":"key"}"#,
            SET_QUERY,
            "key",
            "sk-1",
        ),
    ];
    for (name, settings, tag, field, value) in cases {
        let decoded = own(&header(name, settings), b"sk-1").unwrap();
        assert_eq!(
            decoded,
            Decoded {
                fields: vec![(tag, field.to_string(), value.to_string())],
                facts: vec![CACHE_ZERO],
            },
            "{name}"
        );
    }
}

/// A keyless binding, and a blank credential, present nothing and raise nothing.
#[test]
fn a_keyless_or_blank_credential_presents_nothing() {
    let decoded = own(&header(style::BEARER, "{}"), b"").unwrap();
    assert!(decoded.fields.is_empty());
    assert_eq!(decoded.facts, vec![CACHE_ZERO]);
}

/// Only SP and HTAB padding is blank: a credential of other Unicode whitespace is presented as it
/// came, with no trim selected.
#[test]
fn a_credential_of_other_unicode_whitespace_is_not_blank() {
    for credential in ["\u{2003}", "\u{a0}", "\u{3000}", " \u{2003}"] {
        let decoded = own(&header(style::BEARER, "{}"), credential.as_bytes()).unwrap();
        assert_eq!(
            decoded.fields,
            vec![(
                SET_HEADER,
                "authorization".to_string(),
                format!("Bearer {credential}")
            )],
            "{credential:?}"
        );
    }
}

/// A put the reply refuses (`Full`) fails the answer: neither the field nor the cache fact is
/// dropped while the call reports success.
#[test]
fn a_put_the_reply_refuses_fails_the_answer() {
    for (name, settings) in [(style::BEARER, "{}"), (style::QUERY_KEY, "{}")] {
        let h = header(name, settings);
        let mut puts = 0;
        let answered = answer(&h.binding, Source::Own(b"sk-1"), |put| {
            puts += 1;
            match put {
                Put::CacheS(_) => Ok(()),
                Put::Header(..) | Put::Query(..) => Err(Full),
            }
        });
        assert!(answered.is_err(), "{name}: a refused field");
        assert_eq!(puts, 1, "{name}: nothing is put after the refused field");
        let answered = answer(&h.binding, Source::Own(b"sk-1"), |put| match put {
            Put::CacheS(_) => Err(Full),
            Put::Header(..) | Put::Query(..) => Ok(()),
        });
        assert!(answered.is_err(), "{name}: a refused cache fact");
    }
}

/// A caller's `authorization` credential loses its `Bearer ` scheme word and is presented in the
/// bound style; any other header's value is the credential as it came.
#[test]
fn a_callers_credential_is_presented_in_the_bound_style() {
    let decoded = lent(
        &header(style::BEARER, "{}"),
        "authorization",
        b"Bearer caller-token",
    );
    assert_eq!(
        decoded.fields,
        vec![(
            SET_HEADER,
            "authorization".into(),
            "Bearer caller-token".into()
        )]
    );
    assert_eq!(decoded.facts, vec![CACHE_ZERO]);

    let decoded = lent(&header(style::API_KEY, "{}"), "x-api-key", b"caller-key");
    assert_eq!(
        decoded.fields,
        vec![(SET_HEADER, "api-key".into(), "caller-key".into())]
    );

    let decoded = lent(
        &header(style::QUERY_KEY, r#"{"param":"key"}"#),
        "aUtHoRiZaTiOn",
        b"bEaReR q",
    );
    assert_eq!(decoded.fields, vec![(SET_QUERY, "key".into(), "q".into())]);

    let decoded = lent(
        &header(style::API_KEY, "{}"),
        "x-api-key",
        b"Bearer caller-token",
    );
    assert_eq!(
        decoded.fields,
        vec![(SET_HEADER, "api-key".into(), "Bearer caller-token".into())]
    );
}

/// An `authorization` value shorter than the scheme word, holding only the scheme word, or holding
/// another scheme is answered, never a panic: only a whole leading `Bearer ` is stripped.
#[test]
fn a_callers_authorization_value_without_a_bearer_scheme_is_presented_as_it_came() {
    let h = header(style::API_KEY, "{}");
    for (value, presented) in [
        ("tok", Some("tok")),
        ("Bearer", Some("Bearer")),
        ("Basic abc", Some("Basic abc")),
        ("BearerX", Some("BearerX")),
        ("Bearer ", None),
        ("Bearer  \t", None),
        ("", None),
    ] {
        let decoded = lent(&h, "authorization", value.as_bytes());
        let expected: Vec<_> = presented
            .map(|v| (SET_HEADER, "api-key".to_string(), v.to_string()))
            .into_iter()
            .collect();
        assert_eq!(decoded.fields, expected, "{value:?}");
        assert_eq!(decoded.facts, vec![CACHE_ZERO], "{value:?}");
    }
}

/// A credential no header value may carry fails closed (never forwarding unauthenticated) and
/// raises its declared number, naming the header and never the bytes; a caller credential that is
/// not UTF-8 says so.
#[test]
fn an_unpresentable_credential_fails_closed_and_raises_its_number() {
    let err = own(
        &header(style::API_KEY, r#"{"header":"x-api-key"}"#),
        b"zzq\n",
    )
    .expect_err("own credential with trailing newline must fail closed");
    assert_eq!(err.fail.code(), refused::R_CONFIG);
    let raised = err.raised.expect("a note is raised");
    assert_eq!(raised.number, diag::APIKEY_INVALID_BYTES);
    assert!(raised.text.contains("x-api-key"), "{}", raised.text);
    assert!(
        !raised.text.contains("zzq"),
        "never the credential: {}",
        raised.text
    );

    let err = own(&header(style::QUERY_KEY, r#"{"param":"key"}"#), b"k\n")
        .expect_err("own query-key with newline must fail closed");
    assert_eq!(err.fail.code(), refused::R_CONFIG);
    assert_eq!(
        err.fail.text(),
        "credential: the credential contains invalid query parameter bytes"
    );
    let raised = err.raised.expect("a note is raised");
    assert_eq!(raised.number, diag::APIKEY_INVALID_BYTES);
    assert!(raised.text.contains("param=key"), "{}", raised.text);

    let err = lent_result(
        &header(style::QUERY_KEY, r#"{"param":"key"}"#),
        "x-api-key",
        b"k\n",
    )
    .expect_err("caller query-key with newline must fail closed");
    assert_eq!(err.fail.code(), refused::R_BAD_CREDENTIAL);
    assert_eq!(
        err.fail.text(),
        "credential: the caller credential contains invalid query parameter bytes"
    );

    let err = lent_result(
        &header(style::BEARER, "{}"),
        "authorization",
        b"Bearer a\nb",
    )
    .expect_err("caller credential with newline must fail closed");
    assert_eq!(err.fail.code(), refused::R_BAD_CREDENTIAL);
    assert_eq!(
        err.raised.expect("a note").number,
        diag::AUTH_INVALID_HEADER_BYTES
    );

    let err = lent_result(
        &header(style::BEARER, "{}"),
        "x-api-key",
        &[0xff, 0xfe, b'x'],
    )
    .expect_err("non-UTF-8 caller credential must fail closed");
    assert_eq!(err.fail.code(), refused::R_BAD_CREDENTIAL);
    let raised = err.raised.expect("a note");
    assert_eq!(raised.number, diag::AUTH_INVALID_HEADER_BYTES);
    assert!(raised.text.contains("not valid UTF-8"), "{}", raised.text);
}

#[test]
fn omission_warnings_name_the_field_without_predicting_a_401() {
    let cases = [
        (
            style::API_KEY,
            r#"{"header":"x-api-key"}"#,
            "header=x-api-key",
        ),
        (style::BEARER, "{}", "header=authorization"),
        (style::QUERY_KEY, r#"{"param":"key"}"#, "param=key"),
        (
            style::API_KEY,
            r#"{"families":[{"prefix":"demo-","header":"x-family-key"}]}"#,
            "header=x-family-key",
        ),
    ];
    for (name, settings, field) in cases {
        let err = own(&header(name, settings), b"demo-key\n")
            .expect_err("unpresentable own credential must fail closed");
        assert_eq!(err.fail.code(), refused::R_CONFIG, "{name}");
        let text = err.raised.expect("a note is raised").text;
        assert!(
            text.contains("refusing the call") && text.ends_with(field),
            "{text}"
        );
        assert!(!text.contains("401"), "{text}");
    }
}

/// The diagnostic lines, word for word: one per kind of presentation, for a byte no header value may
/// carry and for a caller credential that is not UTF-8.
#[test]
fn the_diagnostic_lines_are_worded_exactly() {
    let family = r#"{"families":[{"prefix":"fam-","header":"x-api-key"}]}"#;
    let cases = [
        (
            style::API_KEY,
            r#"{"header":"x-api-key"}"#,
            diag::APIKEY_INVALID_BYTES,
            "egress credential contains invalid header bytes (",
            "); refusing the call. header=x-api-key",
        ),
        (
            style::BEARER,
            "{}",
            diag::AUTH_INVALID_HEADER_BYTES,
            "authorization credential contains invalid header bytes (",
            "); refusing the call. header=authorization",
        ),
        (
            style::QUERY_KEY,
            r#"{"param":"key"}"#,
            diag::APIKEY_INVALID_BYTES,
            "egress credential contains invalid bytes (",
            "); refusing the call. param=key",
        ),
        (
            style::API_KEY,
            family,
            diag::CREDENTIAL_INVALID_BYTES,
            "auth credential contains bytes invalid for an HTTP header value (",
            "); refusing the call. header=x-api-key",
        ),
    ];
    for (name, settings, number, head, tail) in cases {
        let h = header(name, settings);
        let byte = if number == diag::CREDENTIAL_INVALID_BYTES {
            "e.g. a trailing newline"
        } else {
            "ASCII control character"
        };
        for (credential, why) in [
            (&b"fam-key\n"[..], byte),
            (&b"fam-key\xff"[..], "not valid UTF-8"),
        ] {
            let err = lent_result(&h, "x-api-key", credential)
                .expect_err("unpresentable caller credential must fail closed");
            assert_eq!(err.fail.code(), refused::R_BAD_CREDENTIAL, "{name}");
            let raised = err.raised.expect("a note is raised");
            assert_eq!(raised.number, number, "{name}");
            assert_eq!(raised.text, format!("{head}{why}{tail}"), "{name}");
        }
    }
}

#[test]
fn an_invalid_utf8_caller_with_no_matching_family_names_the_passthrough_header() {
    let h = header(
        style::API_KEY,
        r#"{"families":[{"prefix":"fam-","header":"x-family"}],"own":{"header":"x-own"},"passthrough":{"header":"x-caller"}}"#,
    );
    let err = lent_result(&h, "x-inbound", b"other-key\xff")
        .expect_err("non-UTF-8 caller credential must fail closed");
    assert_eq!(err.fail.code(), refused::R_BAD_CREDENTIAL);
    let raised = err.raised.expect("a note is raised");
    assert_eq!(raised.number, diag::CREDENTIAL_INVALID_BYTES);
    assert_eq!(
        raised.text,
        "auth credential contains bytes invalid for an HTTP header value (not valid UTF-8); \
         refusing the call. header=x-caller"
    );
}

/// An own credential that is not UTF-8 is REFUSED R_CONFIG and raises its structured diagnostic.
#[test]
fn an_own_credential_that_is_not_utf8_is_refused() {
    let err = own(&header(style::BEARER, "{}"), &[0xff]).expect_err("refused");
    assert_eq!(err.fail.code(), refused::R_CONFIG);
    assert_eq!(err.fail.text(), "credential: the credential is not UTF-8");
    let raised = err.raised.expect("a note is raised");
    assert_eq!(raised.number, diag::AUTH_INVALID_HEADER_BYTES);
    assert_eq!(
        raised.text,
        "authorization credential contains invalid header bytes (not valid UTF-8); \
         refusing the call. header=authorization"
    );
}

#[test]
fn malformed_outer_json_is_distinguished_from_the_wrong_field_type() {
    let cases = [
        (r#"{"style":"example-style""#, "not well-formed JSON"),
        (r#"{"style":["example-style"]}"#, "wrong type"),
    ];
    for (config, classification) in cases {
        let (code, text) = refusal(config);
        assert_eq!(code, refused::R_CONFIG);
        assert!(text.starts_with("config: "), "{text}");
        assert!(text.contains(classification), "{text}");
        for excerpt in ["example-style", " at line ", " at position "] {
            assert!(!text.contains(excerpt), "{text}");
        }
        assert!(!text.contains(['\r', '\n']), "{text:?}");
    }
}

#[test]
fn unknown_nested_fields_are_named_on_one_line_without_their_values() {
    let cases = [
        (
            r#"{"style":"api-key","settings":{"own":{"heder":"example-value"}}}"#,
            "heder",
        ),
        (
            r#"{"style":"api-key","settings":{"own":{"header\tlabel\n":"example-value"}}}"#,
            r"header\tlabel\n",
        ),
        (
            r#"{"style":"bearer","credential":{"$secret":1,"label":"example-value"}}"#,
            "label",
        ),
        (
            r#"{"style":"bearer","credential":{"$secret":1,"extra\tlabel\n":"example-value"}}"#,
            r"extra\tlabel\n",
        ),
    ];
    for (config, field) in cases {
        let (code, text) = refusal(config);
        assert_eq!(code, refused::R_CONFIG);
        assert!(!text.contains(['\t', '\r', '\n']), "{text:?}");
        assert!(text.contains(&format!("unknown field `{field}`")), "{text}");
        assert!(!text.contains("example-value"), "{text}");
    }
}

/// AN EXPLICIT `"trim_start": null` IS REFUSED, unlike a null `header` or a null top-level setting:
/// `trim_start` is a plain flag, so null is not "absent" and never opens with trimming silently
/// off. `from_config` is the one judgement `check` and `open` share, so both refuse it R_CONFIG,
/// naming the setting that holds it.
#[test]
fn an_explicit_null_trim_start_is_refused_by_check_and_open() {
    for (settings, setting) in [
        (r#"{"own":{"header":"x-key","trim_start":null}}"#, "own"),
        (
            r#"{"passthrough":{"header":"x-key","trim_start":null}}"#,
            "passthrough",
        ),
        (
            r#"{"families":[{"prefix":"sk-","header":"x-key","trim_start":null}]}"#,
            "families",
        ),
    ] {
        let config = format!(r#"{{"style":"api-key","settings":{settings}}}"#);
        let (code, text) = refusal(&config);
        assert_eq!(code, refused::R_CONFIG, "{config}");
        assert!(
            text.contains(&format!("outbound auth setting `{setting}` is invalid")),
            "{text}"
        );
    }
}

/// The config judgement: the shape, then the style, then the settings, in the refusal's own words.
#[test]
fn the_config_judgement_refuses_by_name() {
    for config in [
        "[1]",
        "nope",
        r#"{"settings":{}}"#,
        r#"{"style":"bearer","extra":1}"#,
        r#"{"style":"bearer","credential":"sk-live"}"#,
        r#"{"style":"bearer","credential":{"$secret":1,"x":2}}"#,
        r#"{"style":"other"}"#,
        r#"{"style":"x-goog-api-key"}"#,
        r#"{"style":"bearer","settings":[1]}"#,
    ] {
        let (code, text) = refusal(config);
        assert_eq!(code, refused::R_CONFIG, "{config}");
        assert!(!text.contains("sk-live"), "never a value: {text}");
    }
    let (_, text) = refusal(r#"{"style":"bearer","settings":{"a":1,"b":2}}"#);
    assert!(text.contains("`a`") && text.contains("`b`"), "{text}");
    // A config that names a secret handle and the keys a style reads is accepted (a 1.5.5
    // `protocol` is dropped).
    for config in [
        r#"{"style":"bearer","credential":{"$secret":7}}"#,
        r#"{"style":"api-key","credential":{"$secret":7},"settings":{"header":"x-key","protocol":"p"}}"#,
    ] {
        assert!(Header::from_config(config.as_bytes()).is_ok(), "{config}");
    }
}

#[test]
fn a_legacy_config_settles_with_its_style_secret_handle_and_settings() {
    let legacy = br#"{
        "style": "api-key",
        "credential": {"$secret": 48129},
        "settings": {
            "protocol": "legacy-header-auth",
            "header": "X-Default-Key",
            "own": {"header": "X-Own-Key", "trim_start": true},
            "passthrough": {}
        }
    }"#;
    let h = Header::from_config(legacy).expect("the legacy instance opens");
    let canonical = h.canonical.as_deref().expect("the config settles");
    let parsed: serde_json::Value = serde_json::from_str(canonical).expect("valid settled JSON");
    assert_eq!(
        parsed,
        serde_json::json!({
            "style": "api-key",
            "credential": {"$secret": 48129},
            "settings": {
                "header": "X-Default-Key",
                "own": {"header": "X-Own-Key", "trim_start": true},
                "passthrough": {}
            }
        })
    );

    let reopened = Header::from_config(canonical.as_bytes()).expect("the settled instance opens");
    assert_eq!(reopened.secret.map(|s| s.0), Some(48129));
    assert_eq!(
        reopened.canonical, None,
        "the settled config is a fixed point"
    );
}

/// The instance holds a handle, never the credential.
#[test]
fn an_instances_debug_never_prints_a_credential() {
    let h = Header::from_config(br#"{"style":"bearer","credential":{"$secret":7}}"#).unwrap();
    assert_eq!(h.secret.map(|s| s.0), Some(7));
    // Present canaries through the instance first, so anything it kept would be printed.
    own(&h, b"sk-canary-own").expect("the own canary presents");
    lent(&h, "authorization", b"Bearer sk-canary-caller");
    let shown = format!("{h:?}");
    assert!(!shown.contains("sk-"), "{shown}");
    assert!(!shown.contains("canary"), "{shown}");
}

/// The styles (the three of 1.6.0, then `basic`) are exactly those the describe states, each
/// `STYLE_PER_REQUEST`.
#[test]
fn the_four_styles_are_the_described_ones() {
    assert_eq!(STYLES, ["bearer", "api-key", "query-key", "basic"]);
}

/// RFC 7617 forbids control characters (including HTAB) in Basic passwords: an own Basic password
/// containing HTAB fails closed with `R_CONFIG` and raises the invalid-header-bytes diagnostic.
#[test]
fn basic_password_with_htab_fails_closed_and_raises_invalid_bytes_diagnostic() {
    let h = header(style::BASIC, r#"{"user":"alice"}"#);
    let err = own(&h, b"pass\tword").expect_err("Basic password with HTAB must fail closed");
    assert_eq!(err.fail.code(), refused::R_CONFIG);
    let raised = err.raised.expect("a note is raised");
    assert_eq!(raised.number, diag::AUTH_INVALID_HEADER_BYTES);
    assert!(!raised.text.contains("pass"), "{}", raised.text);
}

/// A mounted secret carrying a trailing newline (e.g. a Kubernetes secret file) fails closed with
/// `R_CONFIG` across every style rather than silently omitting the auth header and returning `Ok`.
#[test]
fn mounted_secret_with_trailing_newline_fails_closed_across_all_styles() {
    for (name, settings) in [
        (style::BEARER, "{}"),
        (style::API_KEY, r#"{"header":"x-api-key"}"#),
        (style::QUERY_KEY, r#"{"param":"key"}"#),
        (style::BASIC, r#"{"user":"svc"}"#),
    ] {
        let err = own(&header(name, settings), b"sk-mounted-secret\n")
            .expect_err("trailing newline in own secret must fail closed");
        assert_eq!(err.fail.code(), refused::R_CONFIG, "{name}");
        assert!(err.raised.is_some(), "{name}");
    }
}

#[test]
fn reply_size_includes_field_padding_and_the_cache_fact() {
    assert_eq!(reply_size(3, 5).unwrap(), 48);
    assert_eq!(reply_size(3, 6).unwrap(), 56);
    assert_eq!(reply_size("authorization".len(), 5007).unwrap(), 5064);
    assert!(reply_size(1, usize::MAX).is_err());
}

/// Canonical `Bearer <token>` passthrough emits the borrowed input header slice directly without
/// restaging, while non-canonical scheme casing still rewrites to `Bearer `.
#[test]
fn canonical_bearer_passthrough_borrows_original_value_without_restaging() {
    let h = header(style::BEARER, "{}");
    let big = format!("Bearer {}", "k".repeat(5000));
    for raw in [&b"Bearer caller-token"[..], big.as_bytes()] {
        let mut emitted_ptr = None;
        let mut emitted_val = Vec::new();
        answer(
            &h.binding,
            Source::Caller {
                header: "authorization",
                value: raw,
            },
            |put| {
                if let Put::Header(name, val) = put {
                    assert_eq!(name, "authorization");
                    emitted_ptr = Some((val.as_ptr(), val.len()));
                    emitted_val.extend_from_slice(val);
                }
                Ok(())
            },
        )
        .expect("answered");
        assert_eq!(emitted_ptr, Some((raw.as_ptr(), raw.len())));
        assert_eq!(emitted_val, raw);
    }

    // Non-canonical scheme casing still rewrites to `Bearer `.
    let decoded = lent(&h, "authorization", b"bEaReR caller-token");
    assert_eq!(
        decoded.fields,
        vec![(
            SET_HEADER,
            "authorization".into(),
            "Bearer caller-token".into()
        )]
    );
}

/// `credential.$secret` accepts the exact 1..=65535 handle range and refuses 0 or 65536.
#[test]
fn secret_handle_bounds_are_enforced() {
    for bad in [0u32, 65536] {
        let cfg = format!(r#"{{"style":"bearer","credential":{{"$secret":{bad}}}}}"#);
        let (code, text) = refusal(&cfg);
        assert_eq!(code, refused::R_CONFIG, "{bad}");
        assert!(
            text.contains("out of range (expected 1..=65535)"),
            "{bad}: {text}"
        );
    }
    for bad in ["1.00000000000000001", "65534.99999999999999999", "1e999"] {
        let cfg = format!(r#"{{"style":"bearer","credential":{{"$secret":{bad}}}}}"#);
        assert_eq!(refusal(&cfg).0, refused::R_CONFIG, "{bad}");
    }
    for (number, good) in [("1", 1), ("65535", 65535), ("481290e-1", 48129)] {
        let cfg = format!(r#"{{"style":"bearer","credential":{{"$secret":{number}}}}}"#);
        let h = Header::from_config(cfg.as_bytes()).expect("in-range handle accepted");
        assert_eq!(h.secret.map(|s| s.0), Some(good));
    }
}

/// An `api-key` binding that customizes only `own` keeps the style default header (`api-key`)
/// for passthrough credentials rather than routing them to the `own` header.
#[test]
fn own_only_api_key_binding_uses_style_default_for_passthrough() {
    let h = header(style::API_KEY, r#"{"own":{"header":"x-own-only"}}"#);
    let own_out = own(&h, b"own-secret").expect("own presented");
    assert_eq!(
        own_out.fields,
        vec![(SET_HEADER, "x-own-only".into(), "own-secret".into())]
    );
    let pass_out = lent(&h, "x-inbound", b"caller-secret");
    assert_eq!(
        pass_out.fields,
        vec![(SET_HEADER, "api-key".into(), "caller-secret".into())]
    );
}
