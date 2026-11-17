// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Unit tests for header presentation vectors, RFC 9110/7617 legality, and family-table matching.

use super::*;

use crate::present::is_legal_header_value;
use crate::test_support::{scheme, uniform};

/// Keys, and whether the wire admits them (the SDK's `http1::is_field_value` rule).
const KEY_VECTORS: &[(&str, bool)] = &[
    ("sk-test-123", true),
    ("", true),
    ("sk\tkey", true),
    ("klucz-\u{142}-\u{e9}", true),
    ("sk\r\ninjected", false),
    ("sk\nkey", false),
    ("sk\u{0}key", false),
    ("sk\u{1}key", false),
    ("sk\u{7f}key", false),
];

#[test]
fn bearer_builder_presents_every_admitted_key_and_omits_the_rest() {
    for &(key, legal) in KEY_VECTORS {
        let expected = if legal && !key.is_empty() {
            vec![("authorization".to_string(), format!("Bearer {key}"))]
        } else {
            Vec::new()
        };
        assert_eq!(
            uniform(Presentation::BEARER).fields(key, Mode::Own),
            expected,
            "the bearer style, key {key:?}"
        );
    }
}

#[test]
fn custom_header_builder_presents_the_raw_key_under_its_own_name() {
    for &(key, legal) in KEY_VECTORS {
        let expected = if legal && !key.is_empty() {
            vec![("x-other-key".to_string(), key.to_string())]
        } else {
            Vec::new()
        };
        assert_eq!(
            uniform(Presentation::raw("x-other-key")).fields(key, Mode::Own),
            expected,
            "a custom header, key {key:?}"
        );
    }
}

#[test]
fn the_two_custom_header_styles_keep_their_own_names() {
    assert_eq!(
        uniform(Presentation::raw("api-key")).fields("key-xyz", Mode::Own),
        vec![("api-key".to_string(), "key-xyz".to_string())]
    );
    assert_eq!(
        uniform(Presentation::raw("x-other-key")).fields("other-key", Mode::Own),
        vec![("x-other-key".to_string(), "other-key".to_string())]
    );
}

#[test]
fn a_custom_header_style_omits_a_key_with_crlf_in_it() {
    for (header, secret) in [
        ("api-key", "key-\r\nX-Forwarded-For: 10.0.0.1"),
        ("x-other-key", "other-key-\r\ninjected"),
        ("api-key", "key-\u{0}-nul"),
    ] {
        assert!(
            uniform(Presentation::raw(header))
                .fields(secret, Mode::Own)
                .is_empty(),
            "{header} put an un-encodable key on the wire"
        );
    }
}

#[test]
fn header_value_rule_is_the_header_value_type_rule() {
    for b in 0u8..=0x7F {
        let refused = (b < 0x20 && b != b'\t') || b == 0x7F;
        let s = format!("k{}k", b as char);
        assert_eq!(is_legal_header_value(&s), !refused, "byte {b:#04x}");
    }
    for &(key, legal) in KEY_VECTORS {
        assert_eq!(is_legal_header_value(key), legal, "key {key:?}");
    }
}

fn family_scheme() -> Binding {
    scheme(
        family_rows(),
        Presentation::raw("x-api-key"),
        Presentation::BEARER,
    )
}

fn family_rows() -> Vec<Family> {
    vec![
        Family {
            prefix: "sk-ant-api".to_string(),
            presented: Presentation {
                header: Some("x-api-key".to_string()),
                trim_start: true,
            },
        },
        Family {
            prefix: "sk-ant-oat".to_string(),
            presented: Presentation::BEARER,
        },
    ]
}

#[test]
fn a_family_table_presents_by_prefix_then_by_mode() {
    let s = family_scheme();
    assert_eq!(
        s.fields(" \t\u{2003}sk-ant-api03-abc", Mode::Own),
        vec![("x-api-key".to_string(), "sk-ant-api03-abc".to_string())],
        "an API key: x-api-key, leading whitespace trimmed"
    );
    assert_eq!(
        s.fields("sk-ant-api03-abc", Mode::Passthrough),
        vec![("x-api-key".to_string(), "sk-ant-api03-abc".to_string())],
        "the family decides whatever the mode"
    );
    assert_eq!(
        s.fields(" \t\u{2003}sk-ant-oat01-xyz", Mode::Own),
        vec![(
            "authorization".to_string(),
            "Bearer  \t\u{2003}sk-ant-oat01-xyz".to_string()
        )]
    );
    assert_eq!(
        s.fields("other", Mode::Own),
        vec![("x-api-key".to_string(), "other".to_string())],
        "no family, own: the own presentation"
    );
    assert_eq!(
        s.fields("other", Mode::Passthrough),
        vec![("authorization".to_string(), "Bearer other".to_string())],
        "no family, a caller's: the passthrough presentation"
    );
}

/// Overlapping and duplicate prefixes keep the first matching row.
#[test]
fn the_first_matching_family_row_wins() {
    let s = scheme(
        vec![
            Family {
                prefix: "sk-é".to_string(),
                presented: Presentation::BEARER,
            },
            Family {
                prefix: "sk-".to_string(),
                presented: Presentation::raw("x-api-key"),
            },
            Family {
                prefix: "sk-ant-".to_string(),
                presented: Presentation::raw("x-narrow"),
            },
            Family {
                prefix: "sk-".to_string(),
                presented: Presentation::raw("x-duplicate"),
            },
        ],
        Presentation::raw("x-own"),
        Presentation::BEARER,
    );
    assert_eq!(
        s.fields("sk-ant-x", Mode::Own),
        vec![("x-api-key".to_string(), "sk-ant-x".to_string())],
        "the broader first match wins over the narrower and duplicate rows"
    );
    assert_eq!(
        s.fields("sk-éx", Mode::Own),
        vec![("authorization".to_string(), "Bearer sk-éx".to_string())],
        "the narrower first match wins even when the broader prefix is probed first"
    );
}

#[test]
fn a_narrower_first_family_row_wins_over_a_broader_later_row() {
    let s = scheme(
        vec![
            Family {
                prefix: "sk-ant-".into(),
                presented: Presentation::raw("x-narrow-key"),
            },
            Family {
                prefix: "sk-".into(),
                presented: Presentation::raw("x-broad-key"),
            },
        ],
        Presentation::raw("x-own"),
        Presentation::BEARER,
    );
    for mode in [Mode::Own, Mode::Passthrough] {
        assert_eq!(
            s.fields("sk-ant-x", mode),
            vec![("x-narrow-key".into(), "sk-ant-x".into())]
        );
        assert_eq!(
            s.fields("sk-x", mode),
            vec![("x-broad-key".into(), "sk-x".into())]
        );
    }
}

#[test]
fn the_first_family_row_wins_when_a_prefix_is_repeated() {
    let s = scheme(
        vec![
            Family {
                prefix: "sk-".into(),
                presented: Presentation::raw("x-first-key"),
            },
            Family {
                prefix: "sk-".into(),
                presented: Presentation::raw("x-later-key"),
            },
        ],
        Presentation::raw("x-own"),
        Presentation::BEARER,
    );
    for mode in [Mode::Own, Mode::Passthrough] {
        assert_eq!(
            s.fields("sk-x", mode),
            vec![("x-first-key".into(), "sk-x".into())]
        );
    }
}

#[test]
fn family_probes_skip_inside_utf8_characters_and_keep_the_first_matching_row() {
    let s = scheme(
        vec![
            Family {
                prefix: "é🦀".into(),
                presented: Presentation::raw("x-narrow"),
            },
            Family {
                prefix: "a".into(),
                presented: Presentation::raw("x-ascii"),
            },
            Family {
                prefix: "abc".into(),
                presented: Presentation::raw("x-ascii"),
            },
            Family {
                prefix: "é".into(),
                presented: Presentation::raw("x-broad"),
            },
            Family {
                prefix: "é".into(),
                presented: Presentation::raw("x-duplicate"),
            },
            Family {
                prefix: "xy".into(),
                presented: Presentation::raw("x-other"),
            },
        ],
        Presentation::raw("x-own"),
        Presentation::BEARER,
    );
    assert_eq!(s.prefix_lengths, [1, 2, 3, 6]);
    for (credential, header) in [
        ("\u{2003}é🦀x", "x-narrow"),
        ("é🦞x", "x-broad"),
        ("é", "x-broad"),
        ("🦀", "x-own"),
        ("", ""),
    ] {
        let fields = s.fields(credential, Mode::Own);
        if header.is_empty() {
            assert!(fields.is_empty());
        } else {
            assert_eq!(fields, [(header.to_owned(), credential.to_owned())]);
        }
    }
}

/// The family table reads as settings data, exactly the shape the kernel resolves at seal.
#[test]
fn a_family_table_reads_from_settings_json() {
    let families: Vec<Family> = serde_json::from_str(
        r#"[{"prefix":"sk-ant-api","header":"x-api-key","trim_start":true},{"prefix":"sk-ant-oat"}]"#,
    )
    .expect("the family table parses");
    assert_eq!(families, family_rows());
}

#[test]
fn interior_whitespace_is_preserved_and_edge_ows_follows_rfc9113() {
    // Interior SP and HTAB are legal HTTP/2 field-value bytes and are preserved in all modes.
    for credential in ["sk test", "sk\ttest", "a \tb"] {
        for mode in [Mode::Own, Mode::Passthrough] {
            assert_eq!(
                uniform(Presentation::BEARER).fields(credential, mode),
                vec![("authorization".into(), format!("Bearer {credential}"))]
            );
            assert_eq!(
                uniform(Presentation::raw("x-api-key")).fields(credential, mode),
                vec![("x-api-key".into(), credential.into())]
            );
        }
    }

    // Leading SP/HTAB: valid for bearer (prefixed with `Bearer `), stripped by `trim_start: true`
    // on raw headers, and refused on raw headers without `trim_start` (RFC 9113 §8.2.1).
    for credential in [
        " leading",
        "\tleading",
        "  sk-ant-api03-abc",
        " sk-ant-oat01-abc",
    ] {
        for mode in [Mode::Own, Mode::Passthrough] {
            assert_eq!(
                uniform(Presentation::BEARER).fields(credential, mode),
                vec![("authorization".into(), format!("Bearer {credential}"))]
            );
            for header in ["api-key", "x-other-key", "x-api-key"] {
                assert!(
                    uniform(Presentation::raw(header))
                        .fields(credential, mode)
                        .is_empty(),
                    "raw header {header} refuses leading OWS {credential:?}"
                );
            }
            let selected = Presentation {
                header: Some("x-api-key".into()),
                trim_start: true,
            };
            assert_eq!(
                uniform(selected).fields(credential, mode),
                vec![("x-api-key".into(), credential.trim_start().into())]
            );
        }
    }

    // Trailing SP/HTAB: refused on bearer and raw headers (with or without `trim_start`),
    // because HTTP/2 forbids field values ending in SP or HTAB (RFC 9113 §8.2.1).
    for credential in ["trailing ", "trailing\t", "\tleading\t", " both "] {
        for mode in [Mode::Own, Mode::Passthrough] {
            assert!(
                uniform(Presentation::BEARER)
                    .fields(credential, mode)
                    .is_empty(),
                "bearer refuses trailing OWS {credential:?}"
            );
            assert!(
                uniform(Presentation::raw("x-api-key"))
                    .fields(credential, mode)
                    .is_empty(),
                "raw header refuses trailing OWS {credential:?}"
            );
            let selected = Presentation {
                header: Some("x-api-key".into()),
                trim_start: true,
            };
            assert!(
                uniform(selected).fields(credential, mode).is_empty(),
                "trim_start raw header still refuses trailing OWS {credential:?}"
            );
        }
    }

    // Query-key and Basic own are encoded rather than raw HTTP header values, so edge spaces
    // remain legal (tabs in Basic own remain forbidden by RFC 7617).
    let mut query = uniform(Presentation::raw("key"));
    query.query = true;
    for credential in [" leading", "trailing ", "\tleading\t"] {
        assert_eq!(
            query.fields(credential, Mode::Own),
            vec![("key".into(), credential.into())]
        );
    }
    assert_eq!(basic_u().fields(" trailing ", Mode::Own).len(), 1);
}

#[test]
fn bearer_presentation_preserves_credentials_beyond_the_stack_buffer() {
    // Either side of each staging size (`Bearer ` is 7 bytes of it), then the heap buffer.
    for len in [505, 506, 4089, 4090, 17 * 1024] {
        let credential = "x".repeat(len);
        for mode in [Mode::Own, Mode::Passthrough] {
            assert_eq!(
                uniform(Presentation::BEARER).fields(&credential, mode),
                vec![("authorization".into(), format!("Bearer {credential}"))],
                "{len}"
            );
        }
    }
}

#[test]
fn wiped_drop_applies_the_zeroize_barrier_after_filling_the_slice() {
    // This checks the source policy. Reading the slice after drop would itself keep the fill
    // observable, so that would give no evidence about the barrier or runtime disclosure.
    let (_, implementation) = include_str!("../present.rs")
        .split_once("\nimpl Drop for Wiped<'_> {")
        .expect("Wiped has a Drop implementation");
    let (body, _) = implementation
        .strip_prefix("\n    fn drop(&mut self) {")
        .and_then(|body| body.split_once("\n    }"))
        .expect("Wiped::drop has a body");
    let statements: String = body
        .lines()
        .map(|line| line.split_once("//").map_or(line, |(code, _)| code))
        .flat_map(str::chars)
        .filter(|ch| !ch.is_whitespace())
        .collect();
    assert_eq!(
        statements,
        "self.0.fill(0);zeroize::optimization_barrier(&*self.0);"
    );
}

/// Every staged copy of a credential is one that is wiped: the stack tiers stage in `Wiped`, the
/// heap tier in a `SecureVec`, and both builders stage through them. This checks the source policy: a
/// copy left on the stack changes no emitted byte.
#[test]
fn every_staged_credential_copy_is_wiped() {
    let source: String = include_str!("../present.rs")
        .chars()
        .filter(|ch| !ch.is_whitespace())
        .collect();
    for staging in [
        "letmutbuf=[0_u8;N];letstaged=Wiped(&mutbuf[..len]);fill(staged.0);f(staged.0);",
        "letmutvalue=SecureVec::zeroed(len);fill(&mutvalue[..]);f(&value);",
    ] {
        assert!(source.contains(staging), "{staging}");
    }
    for builder in [
        "fnwith_bearer(key:&str,f:implFnOnce(&[u8])){with_staged(",
        "fnwith_basic(user:&str,password:&str,f:implFnOnce(&[u8])){\
         letplain=user.len()+1+password.len();with_staged(",
    ] {
        assert!(source.contains(builder), "{builder}");
    }
    for buffer in ["letmutbuf=", "letmutvalue="] {
        assert_eq!(source.matches(buffer).count(), 1, "{buffer}");
    }
}

/// A basic binding of user `u` (as `open_binding` builds it).
fn basic_u() -> Binding {
    let mut binding = uniform(Presentation::BEARER);
    binding.user = Some("u".to_string());
    binding
}

#[test]
fn basic_presentation_preserves_credentials_beyond_the_stack_buffer() {
    // `u:x` then `xxx` per step encode as `dTp4` then `eHh4`: either side of each staging size
    // (`Basic ` is 6 bytes of it), then the heap buffer.
    for steps in [125, 126, 1021, 1022, 5000] {
        let credential = format!("x{}", "xxx".repeat(steps));
        let expected = format!("Basic dTp4{}", "eHh4".repeat(steps));
        assert_eq!(
            basic_u().fields(&credential, Mode::Own),
            vec![("authorization".into(), expected)],
            "{steps}"
        );
    }
}

/// Every key RFC 7617 admits (no ASCII control bytes, including HTAB) is presented as basic in own
/// mode, nothing for the rest; a caller's key forwards as a bearer under the HTTP header-value rule.
#[test]
fn basic_builder_presents_every_admitted_key_and_forwards_a_callers_as_a_bearer() {
    for &(key, legal) in KEY_VECTORS {
        let basic_legal = legal && !key.bytes().any(|b| b.is_ascii_control());
        let presented = basic_u().fields(key, Mode::Own);
        match presented.as_slice() {
            [] => assert!(
                !basic_legal || key.is_empty(),
                "the basic style, key {key:?}"
            ),
            [(name, value)] => {
                assert!(
                    basic_legal && !key.is_empty(),
                    "the basic style, key {key:?}"
                );
                assert_eq!(name, "authorization");
                assert!(value.starts_with("Basic dT"), "{value}");
                assert!(!value.contains(key), "{value}");
            }
            more => panic!("one field at most: {more:?}"),
        }
        let expected = if legal && !key.is_empty() {
            vec![("authorization".to_string(), format!("Bearer {key}"))]
        } else {
            Vec::new()
        };
        assert_eq!(
            basic_u().fields(key, Mode::Passthrough),
            expected,
            "a caller's key {key:?}"
        );
    }
}
