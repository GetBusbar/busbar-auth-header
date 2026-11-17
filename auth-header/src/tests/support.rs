// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Shared test helpers for binding presentation and diagnostic assertions.

use crate::cold::{self, Cause};
use crate::present::{Binding, Family, Mode, Presentation, Presented};

pub(crate) fn scheme(
    families: Vec<Family>,
    own: Presentation,
    passthrough: Presentation,
) -> Binding {
    crate::opening::indexed(families, own, Some(passthrough), false)
}

pub(crate) fn uniform(p: Presentation) -> Binding {
    crate::opening::indexed(Vec::new(), p, None, false)
}

impl Binding {
    pub(crate) fn fields(&self, credential: &str, mode: Mode) -> Vec<(String, String)> {
        let mut fields = Vec::new();
        let presented = self.present(credential, mode, |name, value| {
            fields.push((
                name.to_string(),
                String::from_utf8(value.to_vec()).expect("a header value is text"),
            ));
        });
        assert_eq!(
            matches!(presented, Presented::Sent),
            !fields.is_empty(),
            "the answer matches what was emitted"
        );
        fields
    }

    pub(crate) fn note(&self, credential: &str, mode: Mode) -> Option<(u16, String)> {
        match self.present(credential, mode, |_, _| {}) {
            Presented::Unpresentable(p) => Some(cold::line(self, p, Cause::InvalidByte)),
            Presented::Sent | Presented::Absent => None,
        }
    }
}

#[derive(Debug)]
pub(crate) struct Bound {
    pub(crate) binding: Binding,
    pub(crate) credential: Option<String>,
}

impl Bound {
    pub(crate) fn own(&self) -> Vec<(String, String)> {
        self.credential
            .as_deref()
            .map_or_else(Vec::new, |credential| {
                self.binding.fields(credential, Mode::Own)
            })
    }

    pub(crate) fn own_note(&self) -> Option<(u16, String)> {
        self.binding.note(self.credential.as_deref()?, Mode::Own)
    }

    pub(crate) fn passthrough(&self, credential: &str) -> Vec<(String, String)> {
        self.binding.fields(credential, Mode::Passthrough)
    }

    pub(crate) fn present_passthrough(
        &self,
        credential: &str,
        emit: impl FnOnce(&str, &[u8]),
    ) -> bool {
        matches!(
            self.binding.present(credential, Mode::Passthrough, emit),
            Presented::Sent
        )
    }

    pub(crate) fn passthrough_note(&self, credential: &str) -> Option<(u16, String)> {
        self.binding.note(credential, Mode::Passthrough)
    }

    pub(crate) fn query(&self) -> bool {
        self.binding.query
    }
}
