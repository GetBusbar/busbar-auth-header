// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Exported `busbar_plugin` cdylib entrypoint for the header-presentation outbound auth plugin.

#![deny(missing_docs)]
#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]

busbar_plugin_sdk::export!(busbar_auth_header::PLUGIN);
