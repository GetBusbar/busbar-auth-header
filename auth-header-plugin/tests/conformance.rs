// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Compares this plugin's linked and dropped-in doors through the loader.

use busbar_contract::abi::auth::{
    self, slot, BeginLoginIn, CompleteLoginIn, FieldSpan, FieldsIn, FieldsOut, OpenOutboundIn,
    OutboundReadyIn, RequestFacts, VerifyIn, MODE_OWN, MODE_PASSTHROUGH,
};
use busbar_contract::abi::mechanism::call::{Outcome, Span, BLOB_JSON, BLOB_OCTETS};
use busbar_contract::abi::mechanism::KindCode;
use busbar_plugin_test::{
    both, rendering_of, Answer, Auth, Buf, Called, Export, Hook, Host, Image, LoadError, Loans,
    Mutant, Opened, Plane, Refused, Secret, StoreV4, Transport,
};

/// The lib name `Image::cdylib` looks up: this product's cdylib (`BUSBAR_PLUGIN_CDYLIB`).
const LIB: &str = "busbar_auth_header_plugin";

fn host() -> Host {
    Host::new(busbar_contract::services::test_caller_binding())
}

/// The compiled-in door.
fn linked_image() -> Image<Auth> {
    Image::linked(busbar_auth_header::door)
}

/// This crate's own cdylib, beside the test executable's `deps/`. Under CI a missing artifact is a
/// failure, never a skip.
fn dropped_image() -> Image<Auth> {
    Image::cdylib(LIB, busbar_auth_header::door)
}

/// `image` loaded and opened (OPEN and READY ran) with `settings`.
fn open(host: &Host, image: Image<Auth>, settings: &str) -> Opened<Auth> {
    host.open(image, "conformance", settings.as_bytes())
        .expect("the door loads, opens and readies")
}

fn err(e: Option<&[u8]>) -> String {
    e.map(|e| String::from_utf8_lossy(e).replace('\n', " | "))
        .unwrap_or_default()
}

/// A caller's credential of raw `bytes` (not necessarily UTF-8).
fn octets(bytes: &[u8]) -> Option<&[u8]> {
    Some(bytes)
}

/// Each header operation is synchronous: a successful one carries no error.
fn checked<In, Out>(a: &Answer<'_, In, Out>) {
    if a.outcome() == Outcome::Ready {
        assert!(a.error().is_none(), "successful header call has no error");
    }
}

/// What the answer wrote: `name: value` per field, and the flags.
fn read(
    a: &Answer<'_, FieldsIn, FieldsOut>,
    buf: &Buf<u8>,
    spans: &Buf<FieldSpan>,
    n: u32,
) -> String {
    let bytes = a.read(buf);
    let spans = a.read(spans);
    (0..n as usize)
        .map(|i| {
            let f = spans[i];
            let at = |sp: Span| {
                String::from_utf8_lossy(
                    &bytes[sp.offset as usize..sp.offset as usize + sp.len as usize],
                )
                .into_owned()
            };
            format!("{}: {} [flags={}]", at(f.name), at(f.value), f.flags)
        })
        .collect::<Vec<_>>()
        .join(" ; ")
}

fn facts(r: &mut Loans<RequestFacts>) {
    r.method("POST")
        .authority("runtime.signer.example")
        .canonical_path("/model/m/converse")
        .timestamp(1_440_938_160);
}

/// One `fields` call over `bytes`/`fields` of host capacity.
fn fields(
    t: &mut Opened<Auth>,
    handle: u64,
    mode: u32,
    caller: Option<&[u8]>,
    cap: (usize, usize),
) -> String {
    let mut i = Loans::<FieldsIn>::new();
    i.handle(handle)
        .mode(mode)
        .point(auth::POINT_HEAD)
        .request(facts);
    if let Some(caller) = caller {
        i.caller_credential(caller, BLOB_OCTETS);
    }
    let buf = i.field_buf(cap.0);
    let spans = i.fields(cap.1);
    match t.call::<{ slot::FIELDS }>(i) {
        Called::Ready(a) => {
            checked(&a);
            let mut line = format!("fields {:?} {}", a.outcome(), err(a.error()));
            if a.outcome() == Outcome::Ready {
                let n = a.get(|o| o.fields_len);
                line.push_str(&format!(" {}", read(&a, &buf, &spans, n)));
            }
            line
        }
        Called::Pending(p) => {
            p.leak_loans();
            panic!("fields pended");
        }
    }
}

/// `open_outbound`, answering `(line, handle)`.
fn open_outbound(
    t: &mut Opened<Auth>,
    style: &str,
    credential: Option<&str>,
    settings: &str,
) -> (String, u64) {
    let mut i = Loans::<OpenOutboundIn>::new();
    i.style(style).settings(settings, BLOB_JSON);
    if let Some(credential) = credential {
        i.credential(credential, BLOB_OCTETS);
    }
    match t.call::<{ slot::OPEN_OUTBOUND }>(i) {
        Called::Ready(a) => {
            checked(&a);
            (
                format!("open_outbound {style} {:?} {}", a.outcome(), err(a.error())),
                a.get(|o| o.handle),
            )
        }
        Called::Pending(p) => {
            p.leak_loans();
            panic!("open_outbound pended");
        }
    }
}

fn ready(t: &mut Opened<Auth>, handle: u64) -> String {
    let mut i = Loans::<OutboundReadyIn>::new();
    i.handle(handle);
    match t.call::<{ slot::OUTBOUND_READY }>(i) {
        Called::Ready(a) => {
            checked(&a);
            format!("ready {:?} {}", a.outcome(), a.get(|o| o.ready))
        }
        Called::Pending(p) => {
            p.leak_loans();
            panic!("outbound_ready pended");
        }
    }
}

/// The outcome of a kind op that is not exercised for its answer.
macro_rules! outcome_of {
    ($t:expr, $slot:expr, $loans:expr) => {
        match $t.call::<{ $slot }>($loans) {
            Called::Ready(a) => {
                checked(&a);
                a.outcome()
            }
            Called::Pending(p) => {
                p.leak_loans();
                panic!("the op pended");
            }
        }
    };
}

/// THE SCRIPT: every auth op the safe test host can cross, each answer read back. `Host::open` has
/// run OPEN and READY, and dropping the instance runs CLOSE.
fn script(p: &mut Opened<Auth>) -> Vec<String> {
    let mut t = Vec::new();

    t.push(format!("open {:?}", Outcome::Ready));

    let (l, bearer) = open_outbound(p, "bearer", Some("sk-test-123"), "{}");
    t.push(l);
    let (l, api_key) = open_outbound(p, "api-key", Some("azure-key"), "{}");
    t.push(l);
    let (l, goog) = open_outbound(p, "x-goog-api-key", Some("goog-key"), "{}");
    t.push(l);
    let (l, bad_bytes) = open_outbound(p, "bearer", Some("sk\r\ninjected"), "{}");
    t.push(l);
    let (l, keyless) = open_outbound(p, "x-goog-api-key", None, "{}");
    t.push(l);
    t.push(open_outbound(p, "sigv4", Some("k"), "{}").0);
    t.push(open_outbound(p, "kerberos", Some("k"), "{}").0);

    t.push(fields(p, bearer, MODE_OWN, None, (256, 4)));
    t.push(fields(p, api_key, MODE_OWN, None, (256, 4)));
    t.push(fields(p, goog, MODE_OWN, None, (256, 4)));
    t.push(fields(p, bad_bytes, MODE_OWN, None, (256, 4)));
    t.push(fields(
        p,
        keyless,
        MODE_PASSTHROUGH,
        octets(b"caller-tok"),
        (256, 4),
    ));
    t.push(fields(
        p,
        bearer,
        MODE_PASSTHROUGH,
        octets(b"caller-tok"),
        (256, 4),
    ));

    t.push(fields(
        p,
        bearer,
        MODE_PASSTHROUGH,
        octets(b"caller\ntok"),
        (256, 4),
    ));
    t.push(fields(
        p,
        bearer,
        MODE_PASSTHROUGH,
        octets(b"caller\xfftok"),
        (256, 4),
    ));
    t.push(fields(p, keyless, MODE_OWN, None, (256, 4)));
    t.push(fields(p, 999, MODE_OWN, None, (256, 4)));

    let (l, query) = open_outbound(p, "query-key", Some("gem-key"), "{}");
    t.push(l);
    let (l, named) = open_outbound(p, "query-key", Some("gem-key"), r#"{"param":"api_key"}"#);
    t.push(l);
    t.push(fields(p, query, MODE_OWN, None, (256, 4)));
    t.push(fields(p, named, MODE_OWN, None, (256, 4)));
    t.push(fields(
        p,
        query,
        MODE_PASSTHROUGH,
        octets(b"caller-tok"),
        (256, 4),
    ));

    for h in [bearer, api_key, goog, keyless] {
        t.push(ready(p, h));
    }

    let mut v = Loans::<VerifyIn>::new();
    v.point(auth::POINT_HEAD);
    t.push(format!("verify {:?}", outcome_of!(p, slot::VERIFY, v)));
    t
}

/// The transcript every build must answer: the 1.5.5 header bytes flagged sensitive, the query
/// parameters flagged as query fields, and each refusal in its own words. The safe test host
/// crosses the kind ops only, so the lifecycle ops (VALIDATE, TICK, CANCEL, REFRESH, RETIRE, CLOSE),
/// a SHORT answer's re-call with larger buffers and the plugin's logged folds are not in it.
const EXPECTED: &[&str] = &[
    "open Ready",
    "open_outbound bearer Ready ",
    "open_outbound api-key Ready ",
    "open_outbound x-goog-api-key Ready ",
    "open_outbound bearer Ready ",
    "open_outbound x-goog-api-key Ready ",
    "open_outbound sigv4 Failed settings: outbound auth style `sigv4` is not served by this plugin",
    "open_outbound kerberos Failed settings: outbound auth style `kerberos` is not served by this \
     plugin",
    "fields Ready  authorization: Bearer sk-test-123 [flags=1]",
    "fields Ready  api-key: azure-key [flags=1]",
    "fields Ready  x-goog-api-key: goog-key [flags=1]",
    "fields Ready  ",
    "fields Ready  x-goog-api-key: caller-tok [flags=1]",
    "fields Ready  authorization: Bearer caller-tok [flags=1]",
    "fields Ready  ",
    "fields Ready  ",
    "fields Ready  ",
    "fields Refused the auth plugin refused the request's fields and gave no reason",
    "open_outbound query-key Ready ",
    "open_outbound query-key Ready ",
    "fields Ready  key: gem-key [flags=3]",
    "fields Ready  api_key: gem-key [flags=3]",
    "fields Ready  key: caller-tok [flags=3]",
    "ready Ready 1",
    "ready Ready 1",
    "ready Ready 1",
    "ready Ready 1",
    "verify Refused",
];

#[test]
fn compiled_in_and_dropped_in_answer_every_crossable_op_identically() {
    both::<Auth>(LIB, busbar_auth_header::door, |image, img| {
        let host = host();
        let mut p = open(&host, img, "{}");
        let t = script(&mut p);
        assert_eq!(t, EXPECTED, "the {image} door");
        println!(
            "PROOF auth-header: the {image} door answered {} ops",
            t.len()
        );
    });
}

#[test]
fn the_door_refuses_every_other_kind_linked_and_dropped() {
    fn manifest_kind(want: KindCode) -> Option<Refused> {
        Some(Refused::Load(LoadError::ManifestKind {
            stated: KindCode::Auth,
            want,
        }))
    }
    // The linked door, stating its honest Statement (an unaltered mutant of it carries the
    // Statement the dropped image is checked against, so the kind refusal is the manifest's).
    macro_rules! refuses {
        ($($kind:ty => $want:ident),+ $(,)?) => {$({
            let linked = Image::<$kind>::mutant_as(
                Mutant::of(busbar_auth_header::door),
                busbar_auth_header::door,
            );
            assert_eq!(
                host().open(linked, "conformance", b"{}").err(),
                manifest_kind(KindCode::$want),
                "linked as {}",
                stringify!($want)
            );
            let dropped = Image::<$kind>::cdylib(LIB, busbar_auth_header::door);
            assert_eq!(
                host().open(dropped, "conformance", b"{}").err(),
                manifest_kind(KindCode::$want),
                "dropped as {}",
                stringify!($want)
            );
        })+};
    }
    refuses!(
        Export => Export,
        Hook => Hook,
        Plane => Plane,
        Secret => Secret,
        StoreV4 => Store,
        Transport => Transport,
    );
}

#[test]
fn conformance_honors_the_requested_release_profile() {
    assert!(!(cfg!(debug_assertions) && std::env::var_os("BUSBAR_EXPECT_RELEASE").is_some()));
}

#[test]
fn another_kind_abi_is_refused() {
    let host_abi = busbar_auth_header::door().kind_abi();
    for abi in [host_abi + 1, host_abi.wrapping_sub(1)] {
        let want = LoadError::KindAbi {
            kind: KindCode::Auth,
            door: abi,
            host: host_abi,
        };
        let forged = Image::<Auth>::mutant(Mutant::of(busbar_auth_header::door).kind_abi(abi));
        let refused = host().open(forged, "conformance", b"{}").err();
        let Some(Refused::Load(refused)) = refused else {
            panic!("the forged kind ABI {abi} loaded: {refused:?}");
        };
        assert_eq!(refused, want);
        assert!(refused.to_string().contains("rebuild"));
    }
}

#[test]
fn a_failing_ready_is_refused_once() {
    let before = Mutant::failed_readies();
    let forged = Image::<Auth>::mutant(
        Mutant::of(busbar_auth_header::door).failing_ready("header readiness witness refused"),
    );
    let refused = host().open(forged, "conformance", b"{}").err();
    assert_eq!(
        refused,
        Some(Refused::Ready(String::from(
            "plugin 'busbar-auth-header' ready failed: header readiness witness refused"
        )))
    );
    assert_eq!(Mutant::failed_readies() - before, 1);
}

#[test]
fn declared_needs_match_the_real_statement() {
    let bytes = rendering_of(busbar_auth_header::door).unwrap();
    let statement = busbar_contract::abi::mechanism::rendering::read(&bytes).unwrap();
    assert!(statement.needs.is_empty());
    assert!(!include_str!("../../auth-header/declares.json").contains("\"needs\""));
}

#[test]
fn a_restated_version_does_not_match_the_honest_row() {
    let restated = Image::<Auth>::mutant_as(
        Mutant::of(busbar_auth_header::door).version("0.0.0-wrong-version"),
        busbar_auth_header::door,
    );
    assert_eq!(
        host().open(restated, "conformance", b"{}").err(),
        Some(Refused::Load(LoadError::StatementMismatch))
    );
}

#[test]
fn each_declared_header_style_retains_the_original_outbound_cases() {
    let cases = [
        (
            "bearer",
            "sk-test-123",
            "{}",
            "fields Ready  authorization: Bearer sk-test-123 [flags=1]",
        ),
        (
            "api-key",
            "azure-key",
            "{}",
            "fields Ready  api-key: azure-key [flags=1]",
        ),
        (
            "x-goog-api-key",
            "goog-key",
            "{}",
            "fields Ready  x-goog-api-key: goog-key [flags=1]",
        ),
        (
            "query-key",
            "gem-key",
            r#"{"param":"api_key"}"#,
            "fields Ready  api_key: gem-key [flags=3]",
        ),
    ];
    for image in [linked_image as fn() -> Image<Auth>, dropped_image] {
        for (style, credential, settings, expected) in cases {
            let host = host();
            let mut p = open(&host, image(), settings);
            let (line, handle) = open_outbound(&mut p, style, Some(credential), settings);
            assert_eq!(line, format!("open_outbound {style} Ready "));
            for _ in 0..2 {
                assert_eq!(fields(&mut p, handle, MODE_OWN, None, (256, 4)), expected);
            }
            assert_eq!(ready(&mut p, handle), "ready Ready 1");
            let mut verify = Loans::<VerifyIn>::new();
            verify.point(auth::POINT_HEAD);
            assert_eq!(outcome_of!(p, slot::VERIFY, verify), Outcome::Refused);
            assert_eq!(
                outcome_of!(p, slot::BEGIN_LOGIN, Loans::<BeginLoginIn>::new()),
                Outcome::Refused
            );
            assert_eq!(
                outcome_of!(p, slot::COMPLETE_LOGIN, Loans::<CompleteLoginIn>::new()),
                Outcome::Refused
            );
        }
    }
}

#[test]
fn both_wrong_layout_fingerprints_are_refused() {
    let host_layout = busbar_auth_header::door().parts().layout;
    for stated_layout in [host_layout ^ 1, 0] {
        let forged = || Mutant::of(busbar_auth_header::door).layout(stated_layout);
        let as_linked = Image::<Auth>::mutant(forged());
        let refused = host().open(as_linked, "conformance", b"{}").err();
        let Some(Refused::Load(refused)) = refused else {
            panic!("the forged layout {stated_layout} loaded: {refused:?}");
        };
        let LoadError::KindLayout {
            kind,
            stated,
            host: read,
            ..
        } = &refused
        else {
            panic!("{refused:?}")
        };
        assert_eq!(
            (*kind, *stated, *read),
            (KindCode::Auth, stated_layout, host_layout)
        );
        assert!(refused
            .to_string()
            .contains("rebuild against this busbar-contract"));
        // The same refusal when the row states the honest Statement.
        let as_restated = Image::<Auth>::mutant_as(forged(), busbar_auth_header::door);
        assert_eq!(
            host().open(as_restated, "conformance", b"{}").err(),
            Some(Refused::Load(refused))
        );
    }
}

#[test]
fn outbound_statement_facts_cover_exactly_the_four_exercised_styles() {
    use busbar_contract::abi::mechanism::rendering::{read, read_auth_tail};
    let bytes = rendering_of(busbar_auth_header::door).unwrap();
    let statement = read(&bytes).unwrap();
    let tail = read_auth_tail(&statement.kind_tail).unwrap();
    assert_eq!(tail.caps, auth::CAP_OUTBOUND);
    assert_eq!(tail.facts, auth::FACT_DEFAULT_INBOUND_STYLE);
    let mut styles = tail
        .styles
        .iter()
        .map(|style| style.name.as_str())
        .collect::<Vec<_>>();
    styles.sort();
    assert_eq!(styles, ["api-key", "bearer", "query-key", "x-goog-api-key"]);
    for style in &tail.styles {
        assert_eq!(style.points, auth::POINT_HEAD);
        assert_eq!(style.flags & auth::STYLE_NEEDS_HEADERS, 0);
    }
}

/// Fresh real images complete the successful lifecycle.
#[test]
fn linked_and_dropped_complete_successful_open_ready_close_lifecycle() {
    for image in [linked_image as fn() -> Image<Auth>, dropped_image] {
        let host = host();
        // OPEN and READY run inside `open`; CLOSE runs when `p` drops.
        let mut p = open(&host, image(), "{}");
        let (line, handle) = open_outbound(&mut p, "bearer", Some("lifecycle-key"), "{}");
        assert_eq!(line, "open_outbound bearer Ready ");
        assert_eq!(ready(&mut p, handle), "ready Ready 1");
        assert_eq!(
            fields(&mut p, handle, MODE_OWN, None, (256, 4)),
            "fields Ready  authorization: Bearer lifecycle-key [flags=1]"
        );
    }
}
