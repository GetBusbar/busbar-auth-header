// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The `header` auth as a droppable busbar plugin: the `cdylib` a signed tarball carries
//! (`kind: auth`, key `header`). The logic crate exposes only its registration entry, and its door
//! (`busbar_auth_header::door`) is exported as this image's one symbol (`export_door!`), so the
//! library carries exactly the door a busbar build links.

#![deny(unsafe_code)]

pub use busbar_auth_header::{door, MACRO_DOOR};

/// The exported door: the macro's `#[no_mangle]` symbol is the one exemption.
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
#[expect(
    unsafe_code,
    reason = "boot: the export macro's #[unsafe(no_mangle)] symbol is the one reviewed unsafe exemption of this crate"
)]
mod exported {
    busbar_contract::export_door!(busbar_auth_header::door);
}
