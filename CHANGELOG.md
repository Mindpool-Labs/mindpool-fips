# Changelog

All notable changes to `mindpool-fips` are documented in this file.

## [0.1.0] - 2026-12-08

### Added
- Fail-closed FIPS 140-3 runtime gate (`fips::is_fips_active`, `fips::enforce_fips_mode`,
  `fips::enforce_from_env`) querying live `aws-lc-rs` FIPS module state.
- FIPS-approved cryptographic primitives (`primitives` module): SHA-256 (`sha256`, `sha256_hex`,
  `StreamingSha256`), HMAC-SHA-256 (128-bit minimum key length, constant-time verify), AES-256-GCM
  via `RandomizedNonceKey` internal IV generation, Ed25519 PKCS#8 sign/verify, and `SystemRandom`.
- Optional `tls` feature providing TLS 1.3-only `rustls` `ServerConfig` / `ClientConfig` builders
  and race-safe `init_rustls_provider` with unified FIPS policy enforcement.
- GitHub Actions `CI`, `Verify FIPS 140-3 Build` (`aws-lc-fips-sys v0.14.4` on `ubuntu-24.04`), and
  `Security` (`gitleaks`, `cargo-deny`, `cargo-audit`) workflows.
