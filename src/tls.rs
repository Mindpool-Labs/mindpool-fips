// SPDX-License-Identifier: Apache-2.0

//! Optional `rustls` TLS 1.3 helpers backed by `aws-lc-rs` (and `aws-lc-fips-sys` under `--features fips`).

use std::sync::Arc;

use rustls::crypto::aws_lc_rs as rustls_aws_lc;
use rustls::crypto::CryptoProvider;
use rustls::version::TLS13;
use rustls::{ClientConfig, ConfigBuilder, ServerConfig, WantsVerifier};

use crate::fips::{enforce_fips_mode, evaluate_policy, FipsError, FipsPolicy, FipsStatus};

/// Validates both the live `aws-lc-rs` module and the specific `rustls` [`CryptoProvider`]
/// against `policy` identically (covering both `Required` and `RequiredOrDevOverride`).
fn verify_provider_policy(
    provider: &CryptoProvider,
    policy: FipsPolicy,
) -> Result<FipsStatus, FipsError> {
    let module_status = enforce_fips_mode(policy)?;
    let combined_active = module_status.fips_active && provider.fips();
    evaluate_policy(policy, combined_active)
}

/// Returns a `rustls` `aws-lc-rs` [`CryptoProvider`] after enforcing [`FipsPolicy`] fail-closed
/// against both the live `aws-lc-rs` module and `provider.fips()`.
///
/// # Errors
/// Returns [`FipsError::FipsModuleInactive`] if FIPS mode is required and either the linked
/// module or the `rustls` provider reports non-FIPS.
pub fn build_rustls_provider(
    policy: FipsPolicy,
) -> Result<(Arc<CryptoProvider>, FipsStatus), FipsError> {
    let provider = Arc::new(rustls_aws_lc::default_provider());
    let status = verify_provider_policy(&provider, policy)?;
    Ok((provider, status))
}

/// Installs the `aws-lc-rs` `CryptoProvider` as process default after enforcing [`FipsPolicy`].
/// Handles concurrent initialization races by re-checking the winning installed provider against
/// `policy`.
///
/// # Errors
/// Returns [`FipsError::FipsModuleInactive`] if FIPS is required and the active or installed
/// provider is non-FIPS, or [`FipsError::RustlsProviderInstallFailed`] if installation fails
/// unexpectedly.
pub fn init_rustls_provider(policy: FipsPolicy) -> Result<FipsStatus, FipsError> {
    if let Some(existing) = CryptoProvider::get_default() {
        return verify_provider_policy(existing, policy);
    }

    let owned = rustls_aws_lc::default_provider();
    let status = verify_provider_policy(&owned, policy)?;

    match owned.install_default() {
        Ok(()) => Ok(status),
        Err(_) => {
            if let Some(winner) = CryptoProvider::get_default() {
                verify_provider_policy(winner, policy)
            } else {
                Err(FipsError::RustlsProviderInstallFailed)
            }
        }
    }
}

/// Starts a **TLS 1.3-only** `rustls::ServerConfig` builder backed by `aws-lc-rs`.
///
/// # Errors
/// Returns [`FipsError::FipsModuleInactive`] if the FIPS policy check fails, or
/// [`FipsError::TlsConfigFailed`] if rustls rejects the TLS 1.3 protocol configuration.
pub fn tls13_server_config_builder(
    policy: FipsPolicy,
) -> Result<ConfigBuilder<ServerConfig, WantsVerifier>, FipsError> {
    let (provider, _status) = build_rustls_provider(policy)?;
    ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&TLS13])
        .map_err(|err| FipsError::TlsConfigFailed(err.to_string()))
}

/// Starts a **TLS 1.3-only** `rustls::ClientConfig` builder backed by `aws-lc-rs`.
///
/// # Errors
/// Returns [`FipsError::FipsModuleInactive`] if the FIPS policy check fails, or
/// [`FipsError::TlsConfigFailed`] if rustls rejects the TLS 1.3 protocol configuration.
pub fn tls13_client_config_builder(
    policy: FipsPolicy,
) -> Result<ConfigBuilder<ClientConfig, WantsVerifier>, FipsError> {
    let (provider, _status) = build_rustls_provider(policy)?;
    ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&TLS13])
        .map_err(|err| FipsError::TlsConfigFailed(err.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tls13_builders_enforce_fips_policy_and_construct_under_best_effort() {
        let server = tls13_server_config_builder(FipsPolicy::BestEffort);
        assert!(server.is_ok());

        let client = tls13_client_config_builder(FipsPolicy::BestEffort);
        assert!(client.is_ok());

        let strict = build_rustls_provider(FipsPolicy::Required);
        let strict_no_override = build_rustls_provider(FipsPolicy::RequiredOrDevOverride {
            allow_unvalidated_dev: false,
        });
        if cfg!(feature = "fips") {
            assert!(strict.is_ok());
            assert!(strict_no_override.is_ok());
            if let Ok((provider, status)) = strict {
                assert!(provider.fips());
                assert!(status.fips_active);
            }
        } else {
            assert_eq!(strict.err(), Some(FipsError::FipsModuleInactive));
            assert_eq!(
                strict_no_override.err(),
                Some(FipsError::FipsModuleInactive)
            );
        }
    }

    #[test]
    fn init_rustls_provider_enforces_policy_against_existing_provider() {
        let init = init_rustls_provider(FipsPolicy::BestEffort);
        assert!(init.is_ok());

        let strict_no_override = init_rustls_provider(FipsPolicy::RequiredOrDevOverride {
            allow_unvalidated_dev: false,
        });
        if cfg!(feature = "fips") {
            assert!(strict_no_override.is_ok());
        } else {
            assert_eq!(strict_no_override, Err(FipsError::FipsModuleInactive));
        }
    }
}
