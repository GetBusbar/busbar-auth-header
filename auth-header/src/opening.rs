// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! BINDING-OPEN WORK, outside the request-path marker: what runs once when an instance opens (its
//! settings judged), never per request.

use crate::style::{settings_refusal, Refusal, Settings, PROVIDER_KEYS};

/// One refusal per key `style` does not read, naming it, in the settings' key order: the refusals
/// of one refused binding, gathered once on the open path.
pub(crate) fn unknown_keys(m: &Settings, keys: &[&str]) -> Vec<Refusal> {
    m.keys()
        .filter(|k| !keys.contains(&k.as_str()) && !PROVIDER_KEYS.contains(&k.as_str()))
        .map(|k| settings_refusal(format_args!("unknown key `{}`", k.escape_default())))
        .collect()
}
