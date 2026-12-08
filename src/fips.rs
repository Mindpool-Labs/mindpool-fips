// SPDX-License-Identifier: Apache-2.0

//! Fail-closed FIPS 140-3 runtime gate and status reporting.

use std::env::VarError;
use thiserror::Error;

/// Environment variable requiring an active FIPS 140-3 cryptographic module.
pub const ENV_FIPS_MODE: &str = "MINDPOOL_FIPS_MODE";

/// Development-only override permitting `MINDPOOL_FIPS_MODE=true` on non-FIPS builds.
/// Callers in confidential or production profiles must pass [`FipsPolicy::Required`] instead.
pub const ENV_FIPS_ALLOW_UNVALIDATED_DEV: &str = "MINDPOOL_FIPS_ALLOW_UNVALIDATED_DEV";

/// Policy governing startup enforcement of FIPS 140-3 mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FipsPolicy {
    /// Fail closed unless the linked cryptographic module reports FIPS mode active.
    Required,
    /// Fail closed unless FIPS mode is active or an explicit local-dev override is set.
    RequiredOrDevOverride { allow_unvalidated_dev: bool },
    /// Report actual FIPS module status without failing startup.
    BestEffort,
}

/// Runtime FIPS status returned after evaluating a [`FipsPolicy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FipsStatus {
    /// True only when the live `aws-lc-rs` module reports FIPS mode active.
    pub fips_active: bool,
    /// True when compiled with `--features fips`.
    pub compiled_with_fips_feature: bool,
    /// True only when startup succeeded via `allow_unvalidated_dev` without an active FIPS module.
    pub unvalidated_dev_override_used: bool,
}

/// Errors returned when FIPS enforcement fails closed.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum FipsError {
    #[error(
        "FIPS 140-3 mode is required, but the linked cryptographic module/provider is not in FIPS mode (rebuild with --features fips)"
    )]
    FipsModuleInactive,
    #[error(
        "invalid boolean value for environment variable {name} (expected true/false/1/0/yes/no)"
    )]
    InvalidEnvVar { name: &'static str },
    #[cfg(feature = "tls")]
    #[error(
        "failed to install rustls aws-lc-rs CryptoProvider (another provider may already be installed)"
    )]
    RustlsProviderInstallFailed,
    #[cfg(feature = "tls")]
    #[error("failed to configure rustls TLS 1.3 builder: {0}")]
    TlsConfigFailed(String),
}

/// Returns `true` if and only if the live linked `aws-lc-rs` cryptographic module reports FIPS
/// mode active (`aws_lc_rs::try_fips_mode().is_ok()`).
#[must_use]
pub fn is_fips_active() -> bool {
    aws_lc_rs::try_fips_mode().is_ok()
}

/// Evaluates `policy` against a boolean `active` flag (used for both `aws-lc-rs` and `rustls`
/// providers so enforcement is identical).
pub(crate) fn evaluate_policy(policy: FipsPolicy, active: bool) -> Result<FipsStatus, FipsError> {
    let compiled_with_fips_feature = cfg!(feature = "fips");
    match policy {
        FipsPolicy::Required => {
            if !active {
                return Err(FipsError::FipsModuleInactive);
            }
            Ok(FipsStatus {
                fips_active: true,
                compiled_with_fips_feature,
                unvalidated_dev_override_used: false,
            })
        }
        FipsPolicy::RequiredOrDevOverride {
            allow_unvalidated_dev,
        } => {
            if active {
                Ok(FipsStatus {
                    fips_active: true,
                    compiled_with_fips_feature,
                    unvalidated_dev_override_used: false,
                })
            } else if allow_unvalidated_dev {
                Ok(FipsStatus {
                    fips_active: false,
                    compiled_with_fips_feature,
                    unvalidated_dev_override_used: true,
                })
            } else {
                Err(FipsError::FipsModuleInactive)
            }
        }
        FipsPolicy::BestEffort => Ok(FipsStatus {
            fips_active: active,
            compiled_with_fips_feature,
            unvalidated_dev_override_used: false,
        }),
    }
}

/// Evaluates `policy` against the live linked cryptographic module.
///
/// # Errors
/// Returns [`FipsError::FipsModuleInactive`] if FIPS mode is required and not active.
pub fn enforce_fips_mode(policy: FipsPolicy) -> Result<FipsStatus, FipsError> {
    evaluate_policy(policy, is_fips_active())
}

fn parse_env_bool(name: &'static str) -> Result<Option<bool>, FipsError> {
    match std::env::var(name) {
        Err(VarError::NotPresent) => Ok(None),
        Err(VarError::NotUnicode(_)) => Err(FipsError::InvalidEnvVar { name }),
        Ok(raw) => {
            let v = raw.trim();
            if v.eq_ignore_ascii_case("true") || v == "1" || v.eq_ignore_ascii_case("yes") {
                Ok(Some(true))
            } else if v.eq_ignore_ascii_case("false") || v == "0" || v.eq_ignore_ascii_case("no") {
                Ok(Some(false))
            } else {
                Err(FipsError::InvalidEnvVar { name })
            }
        }
    }
}

/// Evaluates FIPS policy from [`ENV_FIPS_MODE`] and [`ENV_FIPS_ALLOW_UNVALIDATED_DEV`].
///
/// Fails closed with [`FipsError::InvalidEnvVar`] if either environment variable is set to an
/// unrecognized or non-Unicode value.
///
/// # Errors
/// Returns [`FipsError::InvalidEnvVar`] on malformed values, or [`FipsError::FipsModuleInactive`]
/// when `MINDPOOL_FIPS_MODE` is truthy, the linked module is not in FIPS mode, and
/// `MINDPOOL_FIPS_ALLOW_UNVALIDATED_DEV` is not truthy.
pub fn enforce_from_env() -> Result<FipsStatus, FipsError> {
    let fips_mode = parse_env_bool(ENV_FIPS_MODE)?.unwrap_or(false);
    if !fips_mode {
        return enforce_fips_mode(FipsPolicy::BestEffort);
    }
    let allow_unvalidated_dev = parse_env_bool(ENV_FIPS_ALLOW_UNVALIDATED_DEV)?.unwrap_or(false);
    enforce_fips_mode(FipsPolicy::RequiredOrDevOverride {
        allow_unvalidated_dev,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn required_policy_matches_live_fips_module_state() {
        let res = enforce_fips_mode(FipsPolicy::Required);
        if cfg!(feature = "fips") {
            assert_eq!(
                res,
                Ok(FipsStatus {
                    fips_active: true,
                    compiled_with_fips_feature: true,
                    unvalidated_dev_override_used: false,
                })
            );
        } else {
            assert_eq!(res, Err(FipsError::FipsModuleInactive));
        }
    }

    #[test]
    fn dev_override_only_applies_when_explicitly_requested() {
        let denied = enforce_fips_mode(FipsPolicy::RequiredOrDevOverride {
            allow_unvalidated_dev: false,
        });
        if cfg!(feature = "fips") {
            assert!(denied.is_ok());
        } else {
            assert_eq!(denied, Err(FipsError::FipsModuleInactive));
            let allowed = enforce_fips_mode(FipsPolicy::RequiredOrDevOverride {
                allow_unvalidated_dev: true,
            });
            assert_eq!(
                allowed,
                Ok(FipsStatus {
                    fips_active: false,
                    compiled_with_fips_feature: false,
                    unvalidated_dev_override_used: true,
                })
            );
        }
    }

    #[test]
    fn best_effort_reports_honest_status() {
        let status = enforce_fips_mode(FipsPolicy::BestEffort);
        assert!(status.is_ok());
        if let Ok(s) = status {
            assert_eq!(s.fips_active, is_fips_active());
            assert_eq!(s.compiled_with_fips_feature, cfg!(feature = "fips"));
            assert!(!s.unvalidated_dev_override_used);
        }
    }

    #[test]
    fn evaluate_policy_rejects_inactive_provider_under_strict_override_disabled() {
        assert_eq!(
            evaluate_policy(
                FipsPolicy::RequiredOrDevOverride {
                    allow_unvalidated_dev: false
                },
                false
            ),
            Err(FipsError::FipsModuleInactive)
        );
    }
}
