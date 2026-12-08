# Contributing to mindpool-fips

Thank you for your interest in contributing to `mindpool-fips`.

## Developer Certificate of Origin (DCO)

Every commit must include a `Signed-off-by` trailer (`git commit -s`) certifying that you have the
right to submit the work under the [Apache License, Version 2.0](LICENSE).

## Cryptographic & Safety Rules

- `unsafe_code = "forbid"`, `unwrap_used = "deny"`, `expect_used = "deny"`, `panic = "deny"`.
- Only FIPS 140-3 approved primitives backed by `aws-lc-rs` / `aws-lc-fips-sys` may be exposed.
- Runtime FIPS status checks must query the live linked provider (`aws_lc_rs::try_fips_mode()` and
  `rustls` `provider.fips()`), never compile-time feature flags alone.
- Wrap raw symmetric and signing key material in `zeroize::Zeroizing`.

## Verification

Run all checks locally before opening a pull request against `dev`:

```sh
cargo fmt --all --check
cargo clippy --all-targets --features tls -- -D warnings
cargo test --features tls
```

If Go and CMake/Ninja are installed, also verify the real FIPS 140-3 build:

```sh
cargo test --locked --features fips,tls
```
