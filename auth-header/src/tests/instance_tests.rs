// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE INSTANCE over its pure parts: the config judgement (`Header::from_config`, shared by `check`
//! and `open`) and the whole `outbound` answer (`answer`, over a real `Reply`), both credential
//! modes. The Need-driven call and describe/open/close run through the SDK's auth suite in the
//! plugin crate's `tests/suite.rs`.

use super::*;

use busbar_plugin_sdk::records::tag;

use crate::cold::diag;
use crate::present as style;

/// A raised diagnostic, worded: its error number and its line.
#[derive(Debug)]
struct Raised {
    number: u16,
    text: String,
}

/// One answer, decoded, and the diagnostic it raised, worded as the call logs it.
fn worded(h: &Header, (reply, raised): Answer<'_>) -> (Decoded, Option<Raised>) {
    let raised = raised.map(|(presentation, cause)| {
        let (number, text) = crate::cold::line(&h.binding, presentation, cause);
        Raised { number, text }
    });
    (decode(&reply), raised)
}

/// One answer, decoded: the fields it presented as `(tag, name, value)` and its facts.
#[derive(Debug, PartialEq, Eq)]
struct Decoded {
    fields: Vec<(u16, String, String)>,
    facts: Vec<(u32, u64)>,
}

fn decode(reply: &Reply) -> Decoded {
    let mut decoded = Decoded {
        fields: Vec::new(),
        facts: Vec::new(),
    };
    for rec in Records::new(reply.as_bytes()) {
        let rec = rec.expect("the answer is well framed");
        match rec.tag {
            tag::FACT => {
                let fact: FactRec = rec.pod().expect("a fact");
                decoded.facts.push((fact.key, fact.value));
            }
            t => {
                let (name, value) = rec.pair().expect("a field is a pair");
                decoded.fields.push((
                    t,
                    name.to_string(),
                    String::from_utf8(value.to_vec()).expect("a header value is text"),
                ));
            }
        }
    }
    decoded
}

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

fn own(h: &Header, credential: &[u8]) -> Result<(Decoded, Option<Raised>), Fail> {
    answer(&h.binding, Source::Own(credential)).map(|answered| worded(h, answered))
}

fn lent(h: &Header, name: &str, value: &[u8]) -> (Decoded, Option<Raised>) {
    let source = Source::Caller {
        header: name,
        value,
    };
    worded(
        h,
        answer(&h.binding, source).expect("a lent credential is answered"),
    )
}

/// The size the reply is allocated at is the size of the records it then holds, whatever the
/// credential's length: it never grows and holds no spare room.
#[test]
fn the_reply_is_sized_for_exactly_its_records() {
    for credential in ["", "sk-1", &"k".repeat(200), &"j".repeat(4000)] {
        for (name, settings) in [(style::BEARER, "{}"), (style::API_KEY, "{}")] {
            let (reply, _) = answer(
                &header(name, settings).binding,
                Source::Own(credential.as_bytes()),
            )
            .unwrap();
            let fact = record_size(size_of::<FactRec>()).unwrap();
            let field = if credential.is_empty() {
                0
            } else {
                let value = credential.len() + if name == style::BEARER { 7 } else { 0 };
                let header = if name == style::BEARER {
                    "authorization"
                } else {
                    "api-key"
                };
                record_size(size_of::<PairRec>() + header.len() + value).unwrap()
            };
            assert_eq!(reply.len(), field + fact, "{name} {}", credential.len());
        }
    }
}

const SET_HEADER: u16 = auth::tag::SET_HEADER;
const SET_QUERY: u16 = auth::tag::SET_QUERY;
const CACHE_ZERO: (u32, u64) = (auth::F_CACHE_S, 0);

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
        let (decoded, raised) = own(&header(name, settings), b"sk-1").unwrap();
        assert_eq!(
            decoded,
            Decoded {
                fields: vec![(tag, field.to_string(), value.to_string())],
                facts: vec![CACHE_ZERO],
            },
            "{name}"
        );
        assert!(raised.is_none(), "{name}");
    }
}

/// A keyless binding, and a blank credential, present nothing and raise nothing.
#[test]
fn a_keyless_or_blank_credential_presents_nothing() {
    let (decoded, raised) = own(&header(style::BEARER, "{}"), b"").unwrap();
    assert!(decoded.fields.is_empty());
    assert_eq!(decoded.facts, vec![CACHE_ZERO]);
    assert!(raised.is_none());
}

/// A caller's `authorization` credential loses its `Bearer ` scheme word and is presented in the
/// bound style; any other header's value is the credential as it came.
#[test]
fn a_callers_credential_is_presented_in_the_bound_style() {
    let (decoded, raised) = lent(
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
    assert!(raised.is_none());

    let (decoded, _) = lent(&header(style::API_KEY, "{}"), "x-api-key", b"caller-key");
    assert_eq!(
        decoded.fields,
        vec![(SET_HEADER, "api-key".into(), "caller-key".into())]
    );

    let (decoded, _) = lent(
        &header(style::QUERY_KEY, r#"{"param":"key"}"#),
        "aUtHoRiZaTiOn",
        b"bEaReR q",
    );
    assert_eq!(decoded.fields, vec![(SET_QUERY, "key".into(), "q".into())]);

    let (decoded, raised) = lent(
        &header(style::API_KEY, "{}"),
        "x-api-key",
        b"Bearer caller-token",
    );
    assert_eq!(
        decoded.fields,
        vec![(SET_HEADER, "api-key".into(), "Bearer caller-token".into())]
    );
    assert!(raised.is_none());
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
        let (decoded, raised) = lent(&h, "authorization", value.as_bytes());
        let expected: Vec<_> = presented
            .map(|v| (SET_HEADER, "api-key".to_string(), v.to_string()))
            .into_iter()
            .collect();
        assert_eq!(decoded.fields, expected, "{value:?}");
        assert_eq!(decoded.facts, vec![CACHE_ZERO], "{value:?}");
        assert!(raised.is_none(), "{value:?}");
    }
}

/// A credential no header value may carry is omitted and raises its declared number, naming the
/// header and never the bytes; a caller credential that is not UTF-8 says so.
#[test]
fn an_unpresentable_credential_is_omitted_and_raises_its_number() {
    let (decoded, raised) = own(
        &header(style::API_KEY, r#"{"header":"x-api-key"}"#),
        b"zzq\n",
    )
    .unwrap();
    assert!(decoded.fields.is_empty());
    assert_eq!(decoded.facts, vec![CACHE_ZERO]);
    let raised = raised.expect("a note is raised");
    assert_eq!(raised.number, diag::APIKEY_INVALID_BYTES);
    assert!(raised.text.contains("x-api-key"), "{}", raised.text);
    assert!(
        !raised.text.contains("zzq"),
        "never the credential: {}",
        raised.text
    );

    let (decoded, raised) = own(&header(style::QUERY_KEY, r#"{"param":"key"}"#), b"k\n").unwrap();
    assert!(decoded.fields.is_empty());
    let raised = raised.expect("a note is raised");
    assert_eq!(raised.number, diag::APIKEY_INVALID_BYTES);
    assert!(raised.text.contains("param=key"), "{}", raised.text);

    let (_, raised) = lent(
        &header(style::BEARER, "{}"),
        "authorization",
        b"Bearer a\nb",
    );
    assert_eq!(
        raised.expect("a note").number,
        diag::AUTH_INVALID_HEADER_BYTES
    );

    let (decoded, raised) = lent(
        &header(style::BEARER, "{}"),
        "x-api-key",
        &[0xff, 0xfe, b'x'],
    );
    assert!(decoded.fields.is_empty());
    let raised = raised.expect("a note");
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
        let (decoded, raised) = own(&header(name, settings), b"demo-key\n").unwrap();
        assert!(decoded.fields.is_empty(), "{name}");
        let text = raised.expect("a note is raised").text;
        assert!(text.contains("omitting") && text.ends_with(field), "{text}");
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
            "); omitting auth header. header=x-api-key",
        ),
        (
            style::BEARER,
            "{}",
            diag::AUTH_INVALID_HEADER_BYTES,
            "authorization credential contains invalid header bytes (",
            "); omitting auth header. header=authorization",
        ),
        (
            style::QUERY_KEY,
            r#"{"param":"key"}"#,
            diag::APIKEY_INVALID_BYTES,
            "egress credential contains invalid bytes (",
            "); omitting the auth query parameter. param=key",
        ),
        (
            style::API_KEY,
            family,
            diag::CREDENTIAL_INVALID_BYTES,
            "auth credential contains bytes invalid for an HTTP header value (",
            "); omitting the credential header. header=x-api-key",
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
            let (decoded, raised) = lent(&h, "x-api-key", credential);
            assert!(decoded.fields.is_empty(), "{name}");
            let raised = raised.expect("a note is raised");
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
    let (decoded, raised) = lent(&h, "x-inbound", b"other-key\xff");
    assert!(decoded.fields.is_empty());
    assert_eq!(decoded.facts, vec![CACHE_ZERO]);
    let raised = raised.expect("a note is raised");
    assert_eq!(raised.number, diag::CREDENTIAL_INVALID_BYTES);
    assert_eq!(
        raised.text,
        "auth credential contains bytes invalid for an HTTP header value (not valid UTF-8); \
         omitting the credential header. header=x-caller"
    );
}

/// An own credential that is not UTF-8 is REFUSED R_CONFIG, naming the field only.
#[test]
fn an_own_credential_that_is_not_utf8_is_refused() {
    let fail = own(&header(style::BEARER, "{}"), &[0xff]).expect_err("refused");
    assert_eq!(fail.code(), refused::R_CONFIG);
    assert_eq!(fail.text(), "credential: the credential is not UTF-8");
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
    let shown = format!("{h:?}");
    assert!(!shown.contains("sk-"), "{shown}");
}

/// The styles (the three of 1.6.0, then `basic`) are exactly those the describe states, each
/// `STYLE_PER_REQUEST`.
#[test]
fn the_style_flags_are_per_request_for_exactly_the_four_styles() {
    assert_eq!(STYLES, ["bearer", "api-key", "query-key", "basic"]);
    for style in STYLES {
        let mut out = Reply::new();
        out.put_parts(auth::tag::D_STYLE_FLAGS, &style_parts(style))
            .expect("style fits");
        let body = Records::new(out.as_bytes())
            .next()
            .expect("one record")
            .expect("a well-formed record")
            .body;
        assert_eq!(body[..8], auth::STYLE_PER_REQUEST.to_le_bytes());
        assert_eq!(&body[8..], style.as_bytes());
    }
}
