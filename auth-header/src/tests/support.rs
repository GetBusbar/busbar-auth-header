// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Test-only helpers shared by the side test modules: a presented field's bytes as text, the
//! diagnostic a credential raises, and a bound style with the credential it is tested against (the
//! instance holds none; custody supplies it on each call).

use crate::cold::{self, Cause};
use crate::present::{Binding, Family, Mode, Presentation, Presented};

/// The fields as plain pairs, to compare.
pub(crate) trait Plain {
    fn plain(&self) -> Vec<(String, String)>;
}

impl Plain for Vec<(String, String)> {
    fn plain(&self) -> Vec<(String, String)> {
        self.clone()
    }
}

/// A header binding of `families`, then `own` or `passthrough` by mode, by mode.
pub(crate) fn scheme(
    families: Vec<Family>,
    own: Presentation,
    passthrough: Presentation,
) -> Binding {
    Binding {
        families,
        own,
        passthrough,
        query: false,
    }
}

/// A header binding of the same presentation whatever the credential or mode.
pub(crate) fn uniform(p: Presentation) -> Binding {
    scheme(Vec::new(), p.clone(), p)
}

impl Binding {
    /// The fields `credential` presents in `mode`, copied.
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

    /// The diagnostic (error number and line) `credential` raises in `mode` on each request it
    /// presents nothing for: none for an absent credential (not a fault) or one that presents.
    pub(crate) fn note(&self, credential: &str, mode: Mode) -> Option<(u16, String)> {
        match self.present(credential, mode, |_, _| {}) {
            Presented::Unpresentable(p) => Some(cold::line(self, p, Cause::InvalidByte)),
            Presented::Sent | Presented::Absent => None,
        }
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
        self.credential
            .as_deref()
            .map_or_else(Vec::new, |credential| {
                self.binding.fields(credential, Mode::Own)
            })
    }

    /// The diagnostic the own credential raises on each request it presents nothing for.
    pub(crate) fn own_note(&self) -> Option<(u16, String)> {
        self.binding.note(self.credential.as_deref()?, Mode::Own)
    }

    /// The fields a caller's `credential` presents, copied.
    pub(crate) fn passthrough(&self, credential: &str) -> Vec<(String, String)> {
        self.binding.fields(credential, Mode::Passthrough)
    }

    /// Whether a caller's `credential` presents, through `emit`.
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

    /// The diagnostic a caller's `credential` raises when it presents nothing.
    pub(crate) fn passthrough_note(&self, credential: &str) -> Option<(u16, String)> {
        self.binding.note(credential, Mode::Passthrough)
    }

    pub(crate) fn query(&self) -> bool {
        self.binding.query
    }
}
