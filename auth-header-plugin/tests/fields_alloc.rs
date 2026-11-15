// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Compare allocations through the real loaded door in both credential modes. A caller's
//! borrowed credential must allocate no more than the own mode's sealed composition, which always
//! stages its field on the heap: an own count of zero means the counter saw nothing and fails the
//! test. The comparison is relative; it sets no absolute allocation bound.

use busbar_contract::abi::auth::{
    slot, FieldSpan, FieldsIn, OpenOutboundIn, MODE_OWN, MODE_PASSTHROUGH,
};
use busbar_contract::abi::mechanism::call::{Outcome, Span, BLOB_JSON, BLOB_OCTETS};
use busbar_plugin_test::{Auth, Buf, Called, Host, Image, Loans, Opened, Watch};

// Count only allocations made on the calling test thread while the fields call runs.
#[global_allocator]
static ALLOC: Watch = Watch::new();

fn plugin() -> Opened<Auth> {
    Host::new(busbar_contract::services::test_caller_binding())
        .open(
            Image::<Auth>::linked(busbar_auth_header::door),
            "alloc",
            b"{}",
        )
        .expect("the linked door loads and opens")
}

fn open_bearer(t: &mut Opened<Auth>, credential: &str) -> u64 {
    let mut i = Loans::<OpenOutboundIn>::new();
    i.style("bearer")
        .credential(credential, BLOB_OCTETS)
        .settings("{}", BLOB_JSON);
    match t.call::<{ slot::OPEN_OUTBOUND }>(i) {
        Called::Ready(a) => {
            assert_eq!(a.outcome(), Outcome::Ready);
            a.get(|o| o.handle)
        }
        Called::Pending(p) => {
            p.leak_loans();
            panic!("open_outbound pended");
        }
    }
}

/// The host's buffers and loans for one `fields` call, built before counting starts.
fn call_loans(
    handle: u64,
    mode: u32,
    caller: Option<&[u8]>,
    field_capacity: usize,
) -> (Loans<FieldsIn>, Buf<u8>, Buf<FieldSpan>) {
    let mut i = Loans::<FieldsIn>::new();
    i.handle(handle).mode(mode).request(|r| {
        r.method("POST")
            .authority("api.example")
            .canonical_path("/v1/messages")
            .timestamp(1_440_938_160);
    });
    if let Some(caller) = caller {
        i.caller_credential(caller, BLOB_OCTETS);
    }
    let buf = i.field_buf(field_capacity);
    let spans = i.fields(4);
    (i, buf, spans)
}

/// The answer's one field of a `fields` call, as `name: value`.
fn field(
    t: &mut Opened<Auth>,
    handle: u64,
    mode: u32,
    caller: Option<&[u8]>,
    field_capacity: usize,
) -> String {
    let (i, buf, spans) = call_loans(handle, mode, caller, field_capacity);
    match t.call::<{ slot::FIELDS }>(i) {
        Called::Ready(a) => {
            assert_eq!(a.outcome(), Outcome::Ready);
            assert_eq!(a.get(|o| o.fields_len), 1, "one field answered");
            let sp = a.read(&spans)[0];
            let bytes = a.read(&buf);
            let at = |s: Span| {
                String::from_utf8_lossy(&bytes[s.offset as usize..(s.offset + s.len) as usize])
                    .into_owned()
            };
            format!("{}: {}", at(sp.name), at(sp.value))
        }
        Called::Pending(p) => {
            p.leak_loans();
            panic!("fields pended");
        }
    }
}

/// `n` `fields` calls of `mode`, each counted; the answers read back.
fn counted(
    t: &mut Opened<Auth>,
    handle: u64,
    mode: u32,
    caller: Option<&[u8]>,
    n: usize,
) -> (usize, String) {
    counted_with_capacity(t, handle, mode, caller, n, 256)
}

fn counted_with_capacity(
    t: &mut Opened<Auth>,
    handle: u64,
    mode: u32,
    caller: Option<&[u8]>,
    n: usize,
    field_capacity: usize,
) -> (usize, String) {
    let mut total = 0;
    let mut field_text = String::new();
    for _ in 0..n {
        let (loans, _, _) = call_loans(handle, mode, caller, field_capacity);
        let mut ready = false;
        let freed = ALLOC.armed_here(b"", || {
            ready = matches!(
                t.call::<{ slot::FIELDS }>(loans),
                Called::Ready(a) if a.outcome() == Outcome::Ready
            );
        });
        assert!(ready, "the counted fields call answered Ready");
        total += freed.allocs;
        field_text = field(t, handle, mode, caller, field_capacity);
    }
    (total, field_text)
}

/// The caller mode's count (8 calls) is at most the own mode's, and the own count is not zero: the
/// own mode stages its sealed field in a heap buffer on every call, so zero means nothing was
/// counted and the comparison would pass vacuously.
fn assert_no_allocation_beyond_own(caller_allocs: usize, own_allocs: usize) {
    assert!(
        own_allocs > 0,
        "the counting allocator saw no allocation in the own mode: nothing was counted"
    );
    assert!(
        caller_allocs <= own_allocs,
        "presenting a caller's credential allocates per request beyond what the own mode does \
         (8 calls each): caller={caller_allocs}, own={own_allocs}"
    );
}

#[test]
fn long_bearer_credentials_keep_the_wire_bytes_and_relative_allocation_contract() {
    let mut plugin = plugin();
    let own_key = "o".repeat(2048);
    let caller_key = "c".repeat(2048);
    let handle = open_bearer(&mut plugin, &own_key);
    let caller = Some(caller_key.as_bytes());
    let own_expected = format!("authorization: Bearer {own_key}");
    let caller_expected = format!("authorization: Bearer {caller_key}");
    let capacity = own_expected.len().max(caller_expected.len());
    let _ = counted_with_capacity(&mut plugin, handle, MODE_OWN, None, 1, capacity);
    let _ = counted_with_capacity(&mut plugin, handle, MODE_PASSTHROUGH, caller, 1, capacity);
    let (own_allocs, own_field) =
        counted_with_capacity(&mut plugin, handle, MODE_OWN, None, 8, capacity);
    let (caller_allocs, caller_field) =
        counted_with_capacity(&mut plugin, handle, MODE_PASSTHROUGH, caller, 8, capacity);
    assert_eq!(own_field, own_expected);
    assert_eq!(caller_field, caller_expected);
    assert_no_allocation_beyond_own(caller_allocs, own_allocs);
}

#[test]
fn a_callers_credential_is_presented_with_no_allocation_beyond_the_own_modes() {
    let mut p = plugin();
    let own = open_bearer(&mut p, "sk-test-123");
    let caller = Some(&b"caller-tok1"[..]);

    let _ = counted(&mut p, own, MODE_OWN, None, 1);
    let _ = counted(&mut p, own, MODE_PASSTHROUGH, caller, 1);

    let (own_allocs, own_field) = counted(&mut p, own, MODE_OWN, None, 8);
    let (caller_allocs, caller_field) = counted(&mut p, own, MODE_PASSTHROUGH, caller, 8);
    assert_eq!(own_field, "authorization: Bearer sk-test-123");
    assert_eq!(caller_field, "authorization: Bearer caller-tok1");
    assert_no_allocation_beyond_own(caller_allocs, own_allocs);
}
