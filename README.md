# mindpool-fips

Shared Apache-2.0 Rust cryptographic foundation for **NIST SP 800-53 SC-13** and **CMMC 2.0 3.13.11** (FIPS 140-3 validated cryptography) across Mindpool Labs binaries (`bowline`, `tack`, `keel`, `task-runtime`, `ne-enclave`, `ne-control-plane`).

## What It Provides

- **Fail-Closed FIPS 140-3 Runtime Gate (`fips` module):**
  - `is_fips_active()` checks the live linked cryptographic module (`aws_lc_rs::try_fips_mode().is_ok()`), not merely compile-time flags.
  - `enforce_fips_mode(FipsPolicy::Required)` fails closed at startup unless the validated `aws-lc-fips-sys` module is active.
- **FIPS-Approved Primitives (`primitives` module, backed strictly by `aws-lc-rs`):**
  - **SHA-256** (`sha256`, `sha256_hex`, `StreamingSha256`) for release manifests, weight verification, and content-free key digests.
  - **HMAC-SHA-256** (`hmac_sha256`, `verify_hmac_sha256`) with constant-time verification for `cache_salt` and prefix digests.
  - **AES-256-GCM** (`aes256_gcm_seal`, `aes256_gcm_open`) for authenticated encryption (explicitly excludes non-FIPS ciphers such as ChaCha20-Poly1305).
  - **Ed25519** (`Ed25519KeyPair`, `ed25519_verify`) for tamper-evident offline evidence bundles.
  - **CSPRNG** (`fill_random`) backed by `aws_lc_rs::rand::SystemRandom`.
- **Optional TLS 1.3 Helpers (`tls` feature):**
  - Installs `rustls::crypto::aws_lc_rs::default_provider()`, verifies `provider.fips() == true` when FIPS is required, and builds **TLS 1.3-only** `ServerConfig` / `ClientConfig` builders.

## Feature Flags

| Feature | Purpose |
|---|---|
| *(default)* | Standard `aws-lc-rs` build for fast local development (no Go/CMake required). |
| `fips` | Enables `aws-lc-rs/fips` (`aws-lc-fips-sys` CMVP-validated module) and `rustls?/fips`. Requires Go + CMake/Ninja at build time. |
| `tls` | Enables `rustls` TLS 1.3 provider initialization and config builders. |

## Environment Variables

- `MINDPOOL_FIPS_MODE=true` — Requires an active FIPS 140-3 validated provider; fails closed otherwise.
- `MINDPOOL_FIPS_ALLOW_UNVALIDATED_DEV=true` — Explicit local-development override when `MINDPOOL_FIPS_MODE=true` on non-FIPS dev builds. Never enable in production or confidential environments.

## Verification

```sh
# Standard dev check
cargo fmt --all --check
cargo clippy --all-targets --features tls -- -D warnings
cargo test --features tls

# Real FIPS 140-3 build & runtime verification (requires Go + CMake/Ninja)
cargo test --features fips,tls
```

## License

Licensed under the [Apache License, Version 2.0](LICENSE). All contributions require DCO sign-off (`git commit -s`).
