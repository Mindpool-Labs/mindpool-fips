# mindpool-fips — Agent & Contributor Guide

## Hard Trust Boundaries
- **Zero business logic:** This crate provides strictly FIPS-approved cryptographic primitives, provider initialization, and TLS 1.3 builders — never application protocols, networking servers, or domain state.
- **No non-FIPS ciphers:** Never expose ChaCha20-Poly1305, MD5, SHA-1 (for new signatures), or TLS < 1.3 in public APIs.
- **Real runtime verification:** `is_fips_active()` MUST query `aws_lc_rs::try_fips_mode().is_ok()` (and `provider.fips()` for `rustls`) — never return `true` solely from a compile-time `cfg!(feature = "fips")` flag.
- **Memory safety & zeroization:** `unsafe_code = "forbid"`, `unwrap_used = "deny"`, `expect_used = "deny"`, `panic = "deny"`. Wrap raw symmetric/signing key material in `zeroize::Zeroizing`.
- **Published OSS hygiene:** Zero internal strategy notes, private customer names, or local paths anywhere in the repo.
- **Git hygiene:** Develop on `dev`, merge to `main` for releases, sign every commit with DCO (`git commit -s`).

## Verification Gates
```sh
cargo fmt --all --check
cargo clippy --all-targets --features tls -- -D warnings
cargo test --features tls
```
