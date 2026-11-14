// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! BINDING-OPEN WORK, outside the request-path marker: what runs once when a binding opens (its
//! settings judged, its own credential copied into its wiped field), never per request. The
//! request-path modules present that field by reference.

use busbar_contract::abi::sdk::cred::Cred;
use busbar_contract::secure::SecureVec;

use crate::present::{Field, Mode, StaticScheme};
use crate::style::{settings_refusal, Refusal, Settings, PROVIDER_KEYS};

impl StaticScheme {
    /// Present `credential` in `mode`: the header pairs to attach, or NONE when the credential
    /// cannot be presented (a byte that is not a legal header value). At most one field is
    /// presented, so the answer is allocated at its size. The bound credential is copied once
    /// into its wiped owned field here, when the binding opens.
    pub fn present(&self, credential: &str, mode: Mode) -> Vec<Field> {
        let mut field: Option<Field> = None;
        self.present_with(credential, mode, |name, value| {
            field = Some((
                String::from_utf8_lossy(name).into_owned(),
                Cred::captured(SecureVec::from(value)),
            ));
        });
        field.map_or_else(Vec::new, |one| vec![one])
    }
}

/// One refusal per key `style` does not read, naming it, in the settings' key order: the refusals
/// of one refused binding, gathered once on the open path.
pub(crate) fn unknown_keys(m: &Settings, keys: &[&str]) -> Vec<Refusal> {
    m.keys()
        .filter(|k| !keys.contains(&k.as_str()) && !PROVIDER_KEYS.contains(&k.as_str()))
        .map(|k| settings_refusal(format_args!("unknown key `{}`", k.escape_default())))
        .collect()
}
