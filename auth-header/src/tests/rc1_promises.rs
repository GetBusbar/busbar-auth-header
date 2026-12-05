// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Release-candidate promise tests (rc1 suite): the header plugin presents an upstream credential
//! verbatim as an Authorization bearer, a raw custom header, or a query parameter. Each test opens
//! the style from its settings as an instance does, then presents a credential in both modes.

use crate::opening::open_binding;
use crate::present::{Binding, Mode, API_KEY, BEARER, QUERY_KEY};

/// A credential holding every character class a real key carries, with no whitespace to trim.
const CREDENTIAL: &str = "sk-Ab09_.~+/=:;,!@#$%^&*()-xyZ";

fn open(style: &str, settings: &str) -> Binding {
    open_binding(style, Some(settings.as_bytes()))
        .expect("the style opens")
        .binding
}

fn field(name: &str, value: &str) -> Vec<(String, String)> {
    vec![(name.to_string(), value.to_string())]
}

#[test]
fn promise_header_presents_verbatim_authorization_bearer() {
    let b = open(BEARER, "{}");
    assert!(!b.query, "a bearer is a header, not a query parameter");
    for mode in [Mode::Own, Mode::Passthrough] {
        assert_eq!(
            b.fields(CREDENTIAL, mode),
            field("authorization", &format!("Bearer {CREDENTIAL}")),
            "{mode:?}"
        );
    }
}

#[test]
fn promise_header_presents_verbatim_raw_custom_header() {
    let b = open(API_KEY, r#"{"header":"x-upstream-key"}"#);
    assert!(!b.query, "a raw header is not a query parameter");
    for mode in [Mode::Own, Mode::Passthrough] {
        assert_eq!(
            b.fields(CREDENTIAL, mode),
            field("x-upstream-key", CREDENTIAL),
            "the credential is the header value itself, no scheme prefix ({mode:?})"
        );
    }
}

#[test]
fn promise_header_presents_verbatim_query_parameter() {
    let b = open(QUERY_KEY, r#"{"param":"api_key"}"#);
    assert!(b.query, "a query-key credential rides the request target");
    for mode in [Mode::Own, Mode::Passthrough] {
        assert_eq!(
            b.fields(CREDENTIAL, mode),
            field("api_key", CREDENTIAL),
            "the credential is the parameter value itself ({mode:?})"
        );
    }
}

#[test]
fn promise_header_presents_verbatim_all_three_presentations_carry_the_same_credential() {
    let bearer = open(BEARER, "{}").fields(CREDENTIAL, Mode::Own);
    let raw = open(API_KEY, "{}").fields(CREDENTIAL, Mode::Own);
    let query = open(QUERY_KEY, "{}").fields(CREDENTIAL, Mode::Own);
    assert_eq!(bearer[0].1, format!("Bearer {CREDENTIAL}"));
    assert_eq!(raw, field("api-key", CREDENTIAL));
    assert_eq!(query, field("key", CREDENTIAL));
}
