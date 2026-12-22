// Copyright 2026 Salesforce, Inc. All rights reserved.

// This module contains common Rust stuff shared between test files.

// Directory where the policies implementations are stored.
pub const POLICY_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/target/wasm32-wasip1/release");

// Directory with the common configurations for tests.
pub const COMMON_CONFIG_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/config");

// Derived from the crate version (implementation name is <asset>-v<major>-<minor>); verify with
// "make show-policy-ref-name".
pub const POLICY_NAME: &str = concat!(
    "spiffe-svid-verification-flex-v",
    env!("CARGO_PKG_VERSION_MAJOR"),
    "-",
    env!("CARGO_PKG_VERSION_MINOR")
);
