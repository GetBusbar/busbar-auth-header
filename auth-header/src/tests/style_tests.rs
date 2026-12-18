// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `open_binding`: every style binds from its settings, and every refusal is 1.5.5's own words in
//! the `settings:` lines the kernel composes; and the caller-credential mode on this mechanism's own
//! styles rather than a separate style.

use super::*;

use crate::cold::diag;
use crate::test_support::Bound;

/// What a raised diagnostic names, read back from its error number and its line's named values:
/// the header (a static header, a bearer, a family table), or the query parameter.
#[derive(Debug, PartialEq, Eq)]
enum Note {
    Header(String),
    Bearer(String),
    Family(String),
    Query(String),
}

impl Note {
    fn of((number, line): (u16, String)) -> Self {
        let named = |name: &str| {
            let (_, value) = line.rsplit_once(name).expect("the line names the value");
            value.to_string()
        };
        match number {
            diag::CREDENTIAL_INVALID_BYTES => Note::Family(named(" header=")),
            diag::AUTH_INVALID_HEADER_BYTES => Note::Bearer(named(" header=")),
            diag::APIKEY_INVALID_BYTES if line.contains(" param=") => Note::Query(named(" param=")),
            diag::APIKEY_INVALID_BYTES => Note::Header(named(" header=")),
            other => panic!("an undeclared error number {other}: {line}"),
        }
    }
}

fn open(
    style: &str,
    credential: Option<&str>,
    settings: &str,
) -> (Result<Bound, Refusal>, Vec<Note>) {
    let r = open_binding(style, Some(settings.as_bytes())).map(|opened| Bound {
        binding: opened.binding,
        credential: credential.map(str::to_string),
    });
    let notes = r
        .as_ref()
        .ok()
        .and_then(Bound::own_note)
        .map(Note::of)
        .into_iter()
        .collect();
    (r, notes)
}

fn lines(r: Result<Bound, Refusal>) -> Vec<String> {
    r.expect_err("the binding is refused")
        .lines()
        .map(str::to_string)
        .collect()
}

fn own(r: Result<Bound, Refusal>) -> Vec<(String, String)> {
    r.expect("the binding opens").own()
}

/// The static styles build their header ONCE, at open, from the default presentation or the
/// dialect's settings.
#[test]
fn the_static_styles_build_their_header_at_open() {
    assert_eq!(
        own(open(BEARER, Some("sk-1"), "{}").0),
        vec![("authorization".to_string(), "Bearer sk-1".to_string())]
    );
    assert_eq!(
        own(open(API_KEY, Some("az-1"), "{}").0),
        vec![("api-key".to_string(), "az-1".to_string())]
    );
    assert_eq!(
        own(open(API_KEY, Some("g-1"), "").0),
        vec![("api-key".to_string(), "g-1".to_string())]
    );
    let table = r#"{"header":"x-api-key","families":[{"prefix":"fam-a","header":"x-api-key","trim_start":true},{"prefix":"fam-b"}],"passthrough":{}}"#;
    assert_eq!(
        own(open(API_KEY, Some(" fam-a03-k"), table).0),
        vec![("x-api-key".to_string(), "fam-a03-k".to_string())]
    );
    assert_eq!(
        own(open(API_KEY, Some("fam-b01-k"), table).0),
        vec![("authorization".to_string(), "Bearer fam-b01-k".to_string())]
    );
}

/// No credential (`api_key: none`) presents no header; an un-encodable one presents none and is
/// noted.
#[test]
fn a_keyless_or_unencodable_credential_presents_nothing() {
    let (r, notes) = open(BEARER, None, "{}");
    assert!(own(r).is_empty());
    assert!(notes.is_empty(), "keyless is not a fault");
    let (r, notes) = open(BEARER, Some(""), "{}");
    assert!(own(r).is_empty());
    assert!(notes.is_empty());
    let (r, notes) = open(BEARER, Some("sk\r\nx"), "{}");
    assert!(own(r).is_empty());
    assert_eq!(notes, [Note::Bearer("authorization".to_string())]);
    let (r, notes) = open(API_KEY, Some("k\u{0}"), "{}");
    assert!(own(r).is_empty());
    assert_eq!(notes, [Note::Header("api-key".to_string())]);
}

/// A bearer's and a credential-family table's note name the field the credential would have ridden
/// in; a caller's unpresentable credential raises its note per request, an empty one none.
#[test]
fn a_note_names_the_field_and_a_callers_credential_raises_its_own() {
    let (r, notes) = open(BEARER, Some("sk\r\nx"), "{}");
    assert!(own(r).is_empty());
    assert_eq!(notes, [Note::Bearer("authorization".to_string())]);
    let families = r#"{"families":[{"prefix":"fam-a","header":"x-api-key","trim_start":true},{"prefix":"fam-b"}],"own":{"header":"x-api-key"}}"#;
    let (_, notes) = open(API_KEY, Some("fam-b01-bad\ntoken"), families);
    assert_eq!(notes, [Note::Family("authorization".to_string())]);
    let (r, notes) = open(API_KEY, None, families);
    assert!(notes.is_empty());
    let binding = r.expect("the binding opens keyless");
    assert!(binding.passthrough("fam-a03-bad\nkey").is_empty());
    assert_eq!(
        binding.passthrough_note("fam-a03-bad\nkey").map(Note::of),
        Some(Note::Family("x-api-key".to_string()))
    );
    assert_eq!(binding.passthrough_note(""), None);
}

/// A style with no configured credential still presents the CALLER's, in caller mode
/// ([`busbar_contract::abi::auth::STYLE_CALLER_CREDENTIAL`]).
#[test]
fn a_style_with_no_own_credential_still_presents_the_callers() {
    let (r, _) = open(API_KEY, None, "{}");
    let binding = r.expect("the binding opens keyless");
    assert!(binding.own().is_empty(), "no own credential: no own header");
    assert_eq!(
        binding.passthrough("caller-key"),
        vec![("api-key".to_string(), "caller-key".to_string())]
    );
    assert!(
        binding.passthrough("").is_empty(),
        "a tokenless caller: no header"
    );
}

/// A family table decides the caller's presentation exactly as it decides the operator's own.
#[test]
fn passthrough_honours_the_family_table_too() {
    let table = r#"{"families":[{"prefix":"fam-b","header":null}],"own":{"header":"x-api-key"},"passthrough":{"header":"x-api-key"}}"#;
    let (r, _) = open(API_KEY, None, table);
    let binding = r.expect("the binding opens");
    assert_eq!(
        binding.passthrough("fam-b01-xyz"),
        vec![(
            "authorization".to_string(),
            "Bearer fam-b01-xyz".to_string()
        )],
        "the family wins over the passthrough default"
    );
    assert_eq!(
        binding.passthrough("other"),
        vec![("x-api-key".to_string(), "other".to_string())]
    );
}

/// Distinct own and passthrough presentations: the operator's credential takes `own`, the
/// caller's takes `passthrough`, never the other's.
#[test]
fn own_and_passthrough_presentations_stay_distinct() {
    let settings = r#"{"own":{"header":"x-own"},"passthrough":{"header":"x-caller"}}"#;
    let binding = open(API_KEY, Some("op-key"), settings)
        .0
        .expect("the binding opens");
    assert_eq!(
        binding.own(),
        vec![("x-own".to_string(), "op-key".to_string())]
    );
    assert_eq!(
        binding.passthrough("caller-key"),
        vec![("x-caller".to_string(), "caller-key".to_string())]
    );
}

#[test]
fn an_unknown_style_or_malformed_settings_is_refused() {
    assert_eq!(
        lines(open("kerberos", Some("k"), "{}").0),
        ["settings: outbound auth style `kerberos` is not served by this plugin"]
    );
    // The style word is escaped like an unknown key: no raw control byte reaches the refusal.
    assert_eq!(
        lines(open("ker\u{1b}[2J\nberos", Some("k"), "{}").0),
        ["settings: outbound auth style `ker\\u{1b}[2J\\nberos` is not served by this plugin"]
    );
    for other in ["[1]", r#""x""#, "7", "true", "null"] {
        assert_eq!(
            lines(open(BEARER, Some("k"), other).0),
            ["settings: outbound auth settings must be a JSON object"],
            "{other}"
        );
    }
    for broken in ["{", r#"{"own":"#, r#"{"own":}"#] {
        assert_eq!(
            lines(open(BEARER, Some("k"), broken).0),
            ["settings: outbound auth settings are not JSON: it is not well-formed JSON (the decoder's text is withheld)"],
            "{broken}"
        );
    }
    // A repeated key keeps its last value; unknown keys are listed in sorted order.
    assert_eq!(
        own(open(
            API_KEY,
            Some("k"),
            r#"{"header":"x-first","header":"x-last"}"#
        )
        .0),
        vec![("x-last".to_string(), "k".to_string())]
    );
    assert_eq!(
        lines(open(BEARER, Some("k"), r#"{"zeta":1,"alpha":2,"zeta":3}"#).0),
        [
            "settings: unknown key `alpha`",
            "settings: unknown key `zeta`"
        ]
    );
    // A value of the wrong type names its key and never the value.
    assert_eq!(
        lines(open(API_KEY, Some("k"), r#"{"own":"sk-pasted-secret"}"#).0),
        ["settings: outbound auth setting `own` is invalid: a field is missing or has the wrong type (the decoder's text is withheld)"]
    );
    assert_eq!(
        lines(open(API_KEY, Some("k"), r#"{"own":{"heder":"x"}}"#).0),
        ["settings: outbound auth setting `own` is invalid: unknown field `heder`, expected `header` or `trim_start`"]
    );
    assert_eq!(
        lines(open(API_KEY, Some("k"), r#"{"families":[{"header":"x"}]}"#).0),
        ["settings: outbound auth setting `families` is invalid: missing field `prefix`"]
    );
    // A presentation or family row is an object: a positional array is the wrong type.
    for (settings, key) in [
        (r#"{"header":"x-api-key","own":[]}"#, "own"),
        (r#"{"passthrough":["x-key",true]}"#, "passthrough"),
        (r#"{"families":[["sk-","x-key"]]}"#, "families"),
    ] {
        assert_eq!(
            lines(open(API_KEY, Some("k"), settings).0),
            [format!("settings: outbound auth setting `{key}` is invalid: a field is missing or has the wrong type (the decoder's text is withheld)")],
            "{settings}"
        );
    }
    assert_eq!(
        lines(open("sigv4", Some("k"), "{}").0),
        ["settings: outbound auth style `sigv4` is not served by this plugin"],
        "a signature is not a header presentation"
    );
    assert_eq!(
        lines(open("jwt-bearer", Some("k"), "{}").0),
        ["settings: outbound auth style `jwt-bearer` is not served by this plugin"],
        "a minted token is not a header presentation"
    );
}

/// THE QUERY STYLE: the credential verbatim under the dialect's parameter (`key` by default), its
/// binding marked as query parameters, never a header; the header styles are not.
#[test]
fn the_query_style_presents_a_query_parameter() {
    let b = open(QUERY_KEY, Some("gem-1"), "{}").0.expect("opens");
    assert!(b.query());
    assert_eq!(b.own(), &[("key".to_string(), "gem-1".to_string())]);
    assert_eq!(
        b.passthrough("caller-1"),
        vec![("key".to_string(), "caller-1".to_string())]
    );
    let named = open(QUERY_KEY, Some("gem-1"), r#"{"param":"api_key"}"#)
        .0
        .expect("opens");
    assert_eq!(named.own(), &[("api_key".to_string(), "gem-1".to_string())]);
    for style in [BEARER, API_KEY] {
        assert!(
            !open(style, Some("k"), "{}").0.expect("opens").query(),
            "{style}"
        );
    }
    assert!(
        own(open(QUERY_KEY, None, "{}").0).is_empty(),
        "no credential, no parameter"
    );
}

#[test]
fn binding_debug_does_not_reveal_its_sealed_credential() {
    let binding = open(BEARER, Some("operator-key"), "{}")
        .0
        .expect("the binding opens");
    // Present both credentials through the binding first, so anything it kept would be printed.
    assert_eq!(binding.own()[0].1, "Bearer operator-key");
    assert_eq!(binding.passthrough("caller-key")[0].1, "Bearer caller-key");
    let shown = format!("{:?}", binding.binding);
    assert!(!shown.contains("operator-key"), "{shown}");
    assert!(!shown.contains("caller-key"), "{shown}");
}

/// A SETTINGS-SUPPLIED HEADER NAME IS AN RFC 9110 TOKEN, or the binding is refused at open, naming
/// the setting: a name the settings carry is this
/// plugin's to judge.
#[test]
fn a_header_name_that_is_no_token_is_refused_at_open() {
    for (settings, setting) in [
        (r#"{"header": "x api key"}"#, "header"),
        (r#"{"header": "X-API-Key "}"#, "header"),
        (r#"{"own": {"header": "x-key\r\n"}}"#, "own.header"),
        (
            r#"{"passthrough": {"header": "x:key"}}"#,
            "passthrough.header",
        ),
        (
            r#"{"families": [{"prefix": "sk-", "header": "bad name"}]}"#,
            "families[0].header",
        ),
    ] {
        let refused = lines(open(API_KEY, Some("k"), settings).0);
        assert_eq!(refused.len(), 1, "{settings}: {refused:?}");
        assert!(
            refused[0].starts_with(&format!("settings: outbound auth setting `{setting}` ")),
            "{settings}: {refused:?}"
        );
    }
    assert!(open(API_KEY, Some("k"), r#"{"header": "x-api-key"}"#)
        .0
        .is_ok());
}

/// A MIXED-CASE HEADER NAME LOADS AND IS PRESENTED LOWER-CASE, as 1.5.5 loaded `header: X-API-Key`
#[test]
fn a_mixed_case_header_name_is_presented_lower_case_as_in_1_5_5() {
    assert_eq!(
        own(open(API_KEY, Some("sk-1"), r#"{"header": "X-API-Key"}"#).0),
        vec![("x-api-key".to_string(), "sk-1".to_string())]
    );
    let families = r#"{"families":[{"prefix":"sk-","header":"X-Family-Key"}]}"#;
    assert_eq!(
        own(open(API_KEY, Some("sk-2"), families).0),
        vec![("x-family-key".to_string(), "sk-2".to_string())]
    );
    let passthrough = r#"{"passthrough":{"header":"X-Pass-Key"}}"#;
    let binding = open(API_KEY, None, passthrough)
        .0
        .expect("the binding opens");
    assert_eq!(
        binding.passthrough("other"),
        vec![("x-pass-key".to_string(), "other".to_string())]
    );
}

/// A QUERY-PARAMETER credential no request target may carry is noted as the parameter it omitted,
/// not as an auth header.
#[test]
fn an_unpresentable_query_credential_is_noted_by_its_parameter() {
    let (r, notes) = open(QUERY_KEY, Some("k\u{0}"), "{}");
    assert!(own(r).is_empty());
    assert_eq!(notes, [Note::Query(QUERY_KEY_DEFAULT_PARAM.to_string())]);
}

#[test]
fn a_settings_value_is_never_quoted_in_a_refusal() {
    for settings in [
        r#"{"own":"sk-pasted-secret"}"#,
        r#"{"header":["sk-pasted-secret"]}"#,
        r#"{"families":[{"prefix":"sk-pasted-secret","header":7}]}"#,
        r#"{"own": sk-pasted-secret}"#,
    ] {
        let refused = lines(open(API_KEY, Some("k"), settings).0);
        assert_eq!(refused.len(), 1, "{refused:?}");
        assert!(refused[0].starts_with("settings: "), "{refused:?}");
        assert!(!refused[0].contains("sk-pasted-secret"), "{refused:?}");
    }
    let refused = lines(open(API_KEY, Some("k"), r#"{"own":"sk-pasted-secret"}"#).0);
    assert!(refused[0].contains("`own`"), "names the key: {refused:?}");
}

/// AN UNKNOWN PER-STYLE KEY IS REFUSED BY NAME (AUTH-STANDARD S2): a typo'd optional key must not
/// silently fall back to its default. Every full parameter set opens; a key forwarded from another
/// configuration (`token_url`, `token_uri`, `scope`, `subject`) is refused like any other.
#[test]
fn an_unknown_settings_key_is_refused_by_name() {
    assert_eq!(
        lines(open(API_KEY, Some("k"), r#"{"heder":"x-api-key"}"#).0),
        ["settings: unknown key `heder`"]
    );
    assert_eq!(
        lines(open(BEARER, Some("k"), r#"{"header":"x-api-key","param":"key"}"#).0),
        [
            "settings: unknown key `header`",
            "settings: unknown key `param`"
        ]
    );
    assert_eq!(
        lines(open(QUERY_KEY, Some("k"), r#"{"header":"x"}"#).0),
        ["settings: unknown key `header`"]
    );
    let full = [
        (
            API_KEY,
            r#"{"header":"x-api-key","families":[{"prefix":"fam-a","header":"x-api-key","trim_start":true},{"prefix":"fam-b"}],"own":{"header":"x-api-key"},"passthrough":{}}"#,
        ),
        (BEARER, r#"{"families":[],"own":{},"passthrough":{}}"#),
        (
            API_KEY,
            r#"{"families":[],"own":{"header":"x-other-key"},"passthrough":{"header":"x-other-key"}}"#,
        ),
        (QUERY_KEY, r#"{"param":"key"}"#),
    ];
    for (style, settings) in full {
        assert!(
            open(style, Some("k"), settings).0.is_ok(),
            "{style} {settings}"
        );
    }
    // A key another configuration once forwarded into every style is no setting here.
    for style in [BEARER, API_KEY, QUERY_KEY] {
        let forwarded = r#"{"token_url":"https://t.example/","token_uri":"https://u.example/","scope":"s","subject":"x"}"#;
        assert_eq!(
            lines(open(style, Some("k"), forwarded).0),
            [
                "settings: unknown key `scope`",
                "settings: unknown key `subject`",
                "settings: unknown key `token_uri`",
                "settings: unknown key `token_url`",
            ],
            "{style}"
        );
    }
}

/// A 1.5.5 bag's `protocol` is dropped whatever its value, before the settings are judged: the
/// binding opens and the canonical settings hold every other value as written.
#[test]
fn a_legacy_protocol_is_dropped_and_the_settings_are_settled() {
    for (style, settings, canonical) in [
        (BEARER, r#"{"protocol":"p"}"#, "{}"),
        (BEARER, r#"{"protocol":null}"#, "{}"),
        (BEARER, r#"{"protocol":["x\ny"]}"#, "{}"),
        (
            API_KEY,
            r#"{"header":"x-api-key","protocol":"p","own":{"header":"x-own"}}"#,
            r#"{"header":"x-api-key","own":{"header":"x-own"}}"#,
        ),
    ] {
        let opened = open_binding(style, Some(settings.as_bytes())).expect("opens");
        assert_eq!(opened.settled.as_deref(), Some(canonical), "{settings}");
    }
    let opened = open_binding(API_KEY, Some(br#"{"header":"x-api-key"}"#)).expect("opens");
    assert_eq!(opened.settled, None, "a canonical bag is a fixed point");
    // Every other key is still judged after the drop.
    assert_eq!(
        lines(open(BEARER, Some("k"), r#"{"protocol":"p","heder":"x"}"#).0),
        ["settings: unknown key `heder`"]
    );
}

#[test]
fn a_nonblank_credential_keeps_its_bytes_unless_its_raw_trim_is_selected() {
    let pair = |n: &str, v: &str| vec![(n.to_string(), v.to_string())];
    for (style, settings, name, own, caller) in [
        (API_KEY, "{}", "api-key", " \t sk-1 \t ", "\t sk-1  "),
        (
            BEARER,
            "{}",
            "authorization",
            "Bearer  \t sk-1 \t ",
            "Bearer \t sk-1  ",
        ),
        (QUERY_KEY, "{}", "key", " \t sk-1 \t ", "\t sk-1  "),
        (
            API_KEY,
            r#"{"own":{"header":"api-key","trim_start":true},"passthrough":{"header":"api-key","trim_start":true}}"#,
            "api-key",
            "sk-1 \t ",
            "sk-1  ",
        ),
    ] {
        let (b, _) = open(style, Some(" \t sk-1 \t "), settings);
        let b = b.expect("opens");
        assert_eq!(b.own(), pair(name, own), "own {style} {settings}");
        assert_eq!(
            b.passthrough("\t sk-1  "),
            pair(name, caller),
            "passthrough {style} {settings}"
        );
    }
    // `basic` too: its tab-refusing password check must not run before the blank check.
    for (style, settings) in [
        (BEARER, "{}"),
        (API_KEY, "{}"),
        (QUERY_KEY, "{}"),
        (BASIC, r#"{"user":"u"}"#),
    ] {
        let (b, notes) = open(style, Some(" \t "), settings);
        let b = b.expect("opens");
        assert!(
            b.own().is_empty(),
            "{style}: a blank credential presents nothing"
        );
        assert!(
            notes.is_empty(),
            "{style}: and is no unpresentable credential"
        );
        assert!(b.passthrough(" \t").is_empty());
        assert!(!b.present_passthrough("  ", |_, _| panic!("emitted")));
        assert_eq!(b.passthrough_note("  "), None);
    }
}

/// A family prefix with leading whitespace can never match (the credential is trimmed before the
/// prefix test), so it is refused by name at open rather than left a silently dead row.
#[test]
fn a_family_prefix_with_leading_whitespace_is_refused_by_name() {
    for prefix in [" fam-", "\\tfam-", "\u{00a0}fam-"] {
        let settings = format!(r#"{{"families":[{{"prefix":"{prefix}","header":"x-api-key"}}]}}"#);
        assert_eq!(
            lines(open(BEARER, Some("k"), &settings).0),
            ["settings: outbound auth setting `families[0].prefix` must not start with whitespace"],
            "{settings}"
        );
    }
}

/// F2: a present-but-blank top-level `header` / `param` is refused by name like the
/// nested ones; absent (or null) keeps the default.
#[test]
fn a_blank_top_level_string_setting_is_refused_by_name() {
    for (style, key) in [(API_KEY, "header"), (QUERY_KEY, "param")] {
        for blank in ["", "  ", "\\t"] {
            let settings = format!(r#"{{"{key}":"{blank}"}}"#);
            assert_eq!(
                lines(open(style, Some("k"), &settings).0),
                [format!(
                    "settings: outbound auth setting `{key}` must not be blank"
                )],
                "{style} {settings}"
            );
        }
        let settings = format!(r#"{{"{key}":null}}"#);
        assert!(open(style, Some("k"), &settings).0.is_ok(), "{settings}");
    }
}

#[test]
fn a_blank_family_prefix_is_refused_by_name() {
    for prefix in ["", " ", "\\t"] {
        let settings = format!(r#"{{"families":[{{"prefix":"sk-"}},{{"prefix":"{prefix}"}}]}}"#);
        assert_eq!(
            lines(open(BEARER, Some("k"), &settings).0),
            ["settings: outbound auth setting `families[1].prefix` must not be blank"],
            "{settings}"
        );
    }
}

#[test]
fn param_is_validated() {
    for bad in [
        "a b",
        "a=b",
        "a&b",
        "a#b",
        "a\\nb",
        "a\\u0000b",
        "a\\u007fb",
        "é",
    ] {
        let settings = format!(r#"{{"param":"{bad}"}}"#);
        assert_eq!(
            lines(open(QUERY_KEY, Some("k"), &settings).0),
            ["settings: outbound auth setting `param` is not a query parameter name"],
            "{settings}"
        );
    }
    for good in ["key", "api_key", "api-key", "X.Key~1"] {
        let settings = format!(r#"{{"param":"{good}"}}"#);
        assert!(
            open(QUERY_KEY, Some("k"), &settings).0.is_ok(),
            "{settings}"
        );
    }
}

#[test]
fn framing_and_routing_fields_are_not_credential_carriers_in_any_presentation() {
    for name in [
        "Host",
        "Content-Length",
        "Transfer-Encoding",
        "Connection",
        "Keep-Alive",
        "TE",
        "Trailer",
        "Upgrade",
        "Proxy-Connection",
    ] {
        for (style, settings, setting) in [
            (API_KEY, sonic_rs::json!({"header":name}), "header"),
            (
                BEARER,
                sonic_rs::json!({"own":{"header":name}}),
                "own.header",
            ),
            (
                BEARER,
                sonic_rs::json!({"passthrough":{"header":name}}),
                "passthrough.header",
            ),
            (
                BEARER,
                sonic_rs::json!({"families":[{"prefix":"sk-","header":name}]}),
                "families[0].header",
            ),
        ] {
            assert_eq!(
                lines(open(style, None, &settings.to_string()).0),
                [format!(
                    "settings: outbound auth setting `{setting}` names an HTTP framing, routing or \
                     connection-control field, not a credential carrier"
                )],
                "{name} in {setting}"
            );
        }
    }
    for name in [
        "Authorization",
        "X-API-Key",
        "Proxy-Authorization",
        "Cookie",
        "x-custom-key",
    ] {
        let settings = sonic_rs::json!({"header":name}).to_string();
        let binding = open(API_KEY, Some("safe-key"), &settings).0.unwrap();
        assert_eq!(
            binding.own(),
            [(name.to_ascii_lowercase(), "safe-key".to_string())]
        );
    }
    assert_eq!(
        own(open(QUERY_KEY, Some("safe-key"), r#"{"param":"Host"}"#).0),
        [("Host".to_string(), "safe-key".to_string())]
    );
}

#[test]
fn unicode_whitespace_removed_by_the_selected_raw_trim_is_absence_not_invalid_bytes() {
    for whitespace in ["\u{2003}", "\u{3000}", "\u{00a0}", " \t\u{2003}\t "] {
        let settings = r#"{"own":{"header":"x-key","trim_start":true},"passthrough":{"header":"x-key","trim_start":true}}"#;
        let binding = open(API_KEY, Some(whitespace), settings).0.unwrap();
        assert!(binding.own().is_empty());
        assert!(
            binding.own_note().is_none(),
            "whitespace has no invalid header byte"
        );
        assert!(binding.passthrough(whitespace).is_empty());
        assert!(binding.passthrough_note(whitespace).is_none());
    }
    let binding = open(API_KEY, Some("\u{2003}sk-key"), r#"{"own":{"header":"x-key","trim_start":true},"passthrough":{"header":"x-key","trim_start":true}}"#).0.unwrap();
    assert_eq!(binding.own(), [("x-key".to_string(), "sk-key".to_string())]);
    assert_eq!(
        binding.passthrough("\u{2003}sk-key"),
        [("x-key".to_string(), "sk-key".to_string())]
    );
    let retained = open(API_KEY, Some("\u{2003}sk-key"), r#"{"header":"x-key"}"#)
        .0
        .unwrap();
    assert_eq!(
        retained.own(),
        [("x-key".to_string(), "\u{2003}sk-key".to_string())]
    );
}

#[test]
fn malformed_nested_settings_are_refused_without_echoing_values_and_null_defaults_remain_valid() {
    for settings in [
        sonic_rs::json!({"own":{"header":17}}),
        sonic_rs::json!({"passthrough":{"trim_start":"SETTINGS-CANARY"}}),
        sonic_rs::json!({"families":[{"prefix":"sk-","unknown":"SETTINGS-CANARY"}]}),
        sonic_rs::json!({"families":[{"prefix":17}]}),
        sonic_rs::json!({"own":{"header":"x-key","unknown":"SETTINGS-CANARY"}}),
        sonic_rs::json!({"token_url":"SETTINGS-CANARY"}),
    ] {
        let errors = lines(open(BEARER, Some("CREDENTIAL-CANARY"), &settings.to_string()).0);
        assert!(!errors.is_empty());
        assert!(
            errors
                .iter()
                .all(|error| !error.contains("SETTINGS-CANARY")
                    && !error.contains("CREDENTIAL-CANARY")),
            "{errors:?}"
        );
    }
    for style in [BEARER, API_KEY, QUERY_KEY] {
        let settings = if style == QUERY_KEY {
            r#"{"param":null}"#
        } else {
            r#"{"families":null,"own":null,"passthrough":null}"#
        };
        assert!(open(style, Some("key"), settings).0.is_ok());
    }
}

/// `trim_start` WITH NO `header` IS REFUSED BY NAME: a presentation without `header` is a bearer,
/// which is never trimmed, so `{"own":{"trim_start":true}}` under `api-key` must not quietly present
/// `authorization: Bearer <key>` in place of the trimmed `api-key` header the operator asked for.
#[test]
fn a_trim_start_with_no_header_is_refused_by_name() {
    for (style, settings, setting) in [
        (API_KEY, r#"{"own":{"trim_start":true}}"#, "own"),
        (
            API_KEY,
            r#"{"passthrough":{"trim_start":true}}"#,
            "passthrough",
        ),
        (
            BEARER,
            r#"{"own":{"header":null,"trim_start":true}}"#,
            "own",
        ),
        (
            API_KEY,
            r#"{"families":[{"prefix":"sk-","header":"x-key"},{"prefix":"tok-","trim_start":true}]}"#,
            "families[1]",
        ),
    ] {
        assert_eq!(
            lines(open(style, Some("k"), settings).0),
            [format!(
                "settings: outbound auth setting `{setting}.trim_start` applies only to a raw \
                 header: `{setting}` names no `header`, so it presents a bearer"
            )],
            "{style} {settings}"
        );
    }
    // No `header` and no `trim_start` is the contract's bearer (a dialect's passthrough default).
    assert_eq!(
        own(open(
            API_KEY,
            Some("k"),
            r#"{"own":{},"passthrough":{"trim_start":false}}"#
        )
        .0),
        vec![("authorization".to_string(), "Bearer k".to_string())]
    );
    assert!(open(
        API_KEY,
        Some("k"),
        r#"{"own":{"header":"x-key","trim_start":true}}"#
    )
    .0
    .is_ok());
}

/// A caller's unpresentable credential is noted by the PASSTHROUGH presentation: as the query
/// parameter on `query-key`, and as the passthrough header (not the own one) where they differ.
#[test]
fn a_callers_unpresentable_credential_is_noted_by_its_passthrough_presentation() {
    let query = open(QUERY_KEY, None, "{}").0.expect("opens");
    assert_eq!(
        query.passthrough_note("bad\nkey").map(Note::of),
        Some(Note::Query(QUERY_KEY_DEFAULT_PARAM.to_string()))
    );
    let named = open(QUERY_KEY, None, r#"{"param":"api_key"}"#)
        .0
        .expect("opens");
    assert_eq!(
        named.passthrough_note("bad\nkey").map(Note::of),
        Some(Note::Query("api_key".to_string()))
    );
    let split = open(
        API_KEY,
        Some("bad\nown"),
        r#"{"own":{"header":"x-own"},"passthrough":{"header":"x-caller"}}"#,
    )
    .0
    .expect("opens");
    assert_eq!(
        split.own_note().map(Note::of),
        Some(Note::Header("x-own".to_string()))
    );
    assert_eq!(
        split.passthrough_note("bad\ncaller").map(Note::of),
        Some(Note::Header("x-caller".to_string()))
    );
}

/// `basic` (RFC 7617) presents the bound password under the settings' `user` as
/// `authorization: Basic base64(user:password)`: the 1.5.5 provider whose `base_url` carried
/// `user:password@` (UD-74). The encoding is RFC 4648 base64 at every padding length, over the
/// user and password as UTF-8. A blank password presents nothing and is no fault; one a header
/// value may not carry presents nothing and is noted as the `authorization` field it would have
/// ridden in. A caller's credential forwards as a bearer: in 1.5.5 an `authorization` header the
/// request set won over the URL's userinfo.
#[test]
fn basic_presents_the_user_and_password_as_rfc_7617_credentials() {
    for (user, password, encoded) in [
        ("Aladdin", "open sesame", "QWxhZGRpbjpvcGVuIHNlc2FtZQ=="),
        ("test", "123\u{a3}", "dGVzdDoxMjPCow=="),
        ("user", "pass", "dXNlcjpwYXNz"),
        ("user", "pas", "dXNlcjpwYXM="),
    ] {
        let settings = format!(r#"{{"user":"{user}"}}"#);
        let (r, notes) = open("basic", Some(password), &settings);
        assert_eq!(
            own(r),
            vec![("authorization".to_string(), format!("Basic {encoded}"))],
            "{user}"
        );
        assert!(notes.is_empty(), "{user}");
    }
    let (r, notes) = open("basic", Some(""), r#"{"user":"u"}"#);
    assert!(own(r).is_empty());
    assert!(notes.is_empty(), "a blank password is not a fault");
    let (r, notes) = open("basic", None, r#"{"user":"u"}"#);
    assert!(own(r).is_empty());
    assert!(notes.is_empty(), "keyless is not a fault");
    let (r, notes) = open("basic", Some("pw\r\nx"), r#"{"user":"u"}"#);
    assert!(own(r).is_empty());
    assert_eq!(notes, [Note::Bearer("authorization".to_string())]);
    let bound = open("basic", Some("pw"), r#"{"user":"u"}"#)
        .0
        .expect("opens");
    assert_eq!(
        bound.passthrough("caller-1"),
        vec![("authorization".to_string(), "Bearer caller-1".to_string())]
    );
    assert!(!bound.query());
}

/// `basic`'s `user` is required, non-blank and free of `:` (RFC 7617 §2: the first colon ends the
/// user-id), refused by name and never quoted; `basic` reads no other key.
#[test]
fn a_basic_user_is_required_nonblank_and_colon_free() {
    assert_eq!(
        lines(open("basic", Some("pw"), "{}").0),
        ["settings: outbound auth setting `user` is required by style `basic`"]
    );
    assert_eq!(
        lines(open("basic", Some("pw"), r#"{"user":" \t"}"#).0),
        ["settings: outbound auth setting `user` must not be blank"]
    );
    let refused = lines(open("basic", Some("pw"), r#"{"user":"secret-ish:part"}"#).0);
    assert_eq!(
        refused,
        ["settings: outbound auth setting `user` must not contain `:` (RFC 7617)"]
    );
    assert!(!refused.concat().contains("secret-ish"));
    // RFC 7617 §2: no control character (RFC 5234 CTL) in the user-id; the value is never quoted.
    for user in [
        r#"al\nice"#,
        r#"al\u0000ice"#,
        r#"al\u007fice"#,
        r#"al\tice"#,
    ] {
        let refused = lines(open("basic", Some("pw"), &format!(r#"{{"user":"{user}"}}"#)).0);
        assert_eq!(
            refused,
            ["settings: outbound auth setting `user` must not contain a control character (RFC 7617)"],
            "{user}"
        );
        assert!(!refused.concat().contains("ice"), "{user}");
    }
    assert_eq!(
        lines(
            open(
                "basic",
                Some("pw"),
                r#"{"user":"u","header":"x","families":[],"param":"p"}"#
            )
            .0
        ),
        [
            "settings: unknown key `families`",
            "settings: unknown key `header`",
            "settings: unknown key `param`",
        ]
    );
}
