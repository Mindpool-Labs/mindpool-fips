# Security policy

## Supported versions

Before `v1.0`, only the latest `main` commit and newest published `v0.x` release receive security
fixes. After `v1.0`, the current minor line and its immediate predecessor are supported unless a
release note states otherwise.

## Private reporting

Do not open a public issue for a suspected cryptographic, FIPS-mode bypass, or TLS vulnerability.
Email `security@mindpool.io` with:

- affected version/commit, target platform, and feature flags (`fips`, `tls`);
- reproduction steps or proof of concept;
- impact, prerequisites, and whether exploitation is active;
- suggested mitigation, if known; and
- a safe contact method.

We aim to acknowledge reports within three business days, provide a triage update within seven,
coordinate remediation and disclosure, and credit reporters who want attribution.

## Scope & Cryptographic Boundary

`mindpool-fips` delegates all cryptographic primitives and FIPS 140-3 self-tests to `aws-lc-rs` /
`aws-lc-fips-sys` and `rustls`. Reports covering fail-open policy enforcement, weak key/parameter
acceptance, non-FIPS cipher exposure, nonce misuse, or zeroization gaps are in scope.
