// SPDX-License-Identifier: Apache-2.0

//! Shared FIPS 140-3 cryptographic foundation for Mindpool Labs Rust binaries.
//!
//! When built with `--features fips`, all cryptographic operations in this crate execute through
//! the CMVP-validated `aws-lc-fips-sys` module. Startup gates fail closed unless the active
//! runtime module reports FIPS mode active.

pub mod fips;
pub mod primitives;
#[cfg(feature = "tls")]
pub mod tls;

pub use fips::{
    enforce_fips_mode, enforce_from_env, is_fips_active, FipsError, FipsPolicy, FipsStatus,
    ENV_FIPS_ALLOW_UNVALIDATED_DEV, ENV_FIPS_MODE,
};
pub use primitives::{
    aes256_gcm_open, aes256_gcm_seal, ed25519_verify, fill_random, hex_lower, hmac_sha256, sha256,
    sha256_hex, verify_hmac_sha256, CryptoError, Ed25519KeyPair, StreamingSha256,
    AES256_GCM_KEY_LEN, AES256_GCM_NONCE_LEN, HMAC_SHA256_MIN_KEY_LEN,
};
