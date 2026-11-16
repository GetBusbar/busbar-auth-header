// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Test-only helpers shared by the side test modules: a presented field's bytes as text, and a bound
//! style with the credential it is tested against (the instance holds none; custody supplies it on
//! each call).

use crate::present::{Mode, StaticScheme};
use crate::style::{Binding, Note};

/// The fields as plain pairs, to compare.
pub(crate) trait Plain {
    fn plain(&self) -> Vec<(String, String)>;
}

impl Plain for Vec<(String, String)> {
    fn plain(&self) -> Vec<(String, String)> {
        self.clone()
    }
}

/// `StaticScheme::present_with`, collected into owned pairs.
pub(crate) trait PresentExt {
    fn present(&self, credential: &str, mode: Mode) -> Vec<(String, String)>;
}

impl PresentExt for StaticScheme {
    fn present(&self, credential: &str, mode: Mode) -> Vec<(String, String)> {
        let mut fields = Vec::new();
        let emitted = self.present_with(credential, mode, |name, value| {
            fields.push((
                name.to_string(),
                String::from_utf8(value.to_vec()).expect("a header value is text"),
            ));
        });
        assert_eq!(
            emitted,
            !fields.is_empty(),
            "the answer matches what was emitted"
        );
        fields
    }
}

/// A bound style and the own credential it is tested against.
#[derive(Debug)]
pub(crate) struct Bound {
    pub(crate) binding: Binding,
    pub(crate) credential: Option<String>,
}

impl Bound {
    /// The fields the own credential presents (none: keyless, blank or unpresentable).
    pub(crate) fn own(&self) -> Vec<(String, String)> {
        let Some(credential) = self.credential.as_deref() else {
            return Vec::new();
        };
        let mut fields = Vec::new();
        self.binding.present_own(credential, |name, value| {
            fields.push((
                name.to_string(),
                String::from_utf8(value.to_vec()).expect("a header value is text"),
            ));
        });
        fields
    }

    /// The note the own credential raises on each request it presents nothing for.
    pub(crate) fn own_note(&self) -> Option<Note<&str>> {
        self.binding.own_note(self.credential.as_deref()?)
    }

    /// The fields a caller's `credential` presents, copied.
    pub(crate) fn passthrough(&self, credential: &str) -> Vec<(String, String)> {
        let mut fields = Vec::new();
        let emitted = self.binding.present_passthrough(credential, |name, value| {
            fields.push((
                name.to_string(),
                String::from_utf8(value.to_vec()).expect("a header value is text"),
            ));
        });
        assert_eq!(
            emitted,
            !fields.is_empty(),
            "the answer matches what was emitted"
        );
        fields
    }

    pub(crate) fn present_passthrough(
        &self,
        credential: &str,
        emit: impl FnOnce(&str, &[u8]),
    ) -> bool {
        self.binding.present_passthrough(credential, emit)
    }

    pub(crate) fn passthrough_note(&self, credential: &str) -> Option<Note<&str>> {
        self.binding.passthrough_note(credential)
    }

    pub(crate) fn query(&self) -> bool {
        self.binding.query()
    }
}
