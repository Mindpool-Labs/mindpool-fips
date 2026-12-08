// SPDX-License-Identifier: Apache-2.0

//! FIPS-approved cryptographic primitives backed strictly by `aws-lc-rs`.
//!
//! Includes SHA-256 (one-shot and streaming), HMAC-SHA-256 (minimum 128-bit key + constant-time
//! verify), AES-256-GCM AEAD using AWS-LC's FIPS-approved internal randomized IV generation
//! (`RandomizedNonceKey`), Ed25519 signing/verification, and OS CSPRNG. Non-FIPS ciphers
//! (such as ChaCha20-Poly1305) are intentionally excluded.

use aws_lc_rs::aead::{Aad, Nonce, RandomizedNonceKey, AES_256_GCM};
use aws_lc_rs::digest::{Context, SHA256};
use aws_lc_rs::hmac::{self, Key as HmacKey, HMAC_SHA256};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use aws_lc_rs::signature::{
    Ed25519KeyPair as AwsEd25519KeyPair, KeyPair, UnparsedPublicKey, ED25519,
};
use thiserror::Error;
use zeroize::Zeroizing;

/// AES-256-GCM key length in bytes (256 bits).
pub const AES256_GCM_KEY_LEN: usize = 32;

/// AES-256-GCM nonce length in bytes (96 bits).
pub const AES256_GCM_NONCE_LEN: usize = 12;

/// Minimum HMAC-SHA-256 key length in bytes (128 bits, strictly above NIST SP 800-131A 112-bit floor).
pub const HMAC_SHA256_MIN_KEY_LEN: usize = 16;

/// Cryptographic operation errors.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum CryptoError {
    #[error("random byte generation failed")]
    RandomFailed,
    #[error("invalid key material or key shorter than approved minimum")]
    InvalidKey,
    #[error("AES-256-GCM encryption failed")]
    EncryptionFailed,
    #[error("AES-256-GCM decryption or authentication tag verification failed")]
    DecryptionFailed,
    #[error("HMAC-SHA-256 verification failed")]
    HmacMismatch,
    #[error("Ed25519 key generation or PKCS#8 decode failed")]
    Ed25519KeyError,
    #[error("Ed25519 signature verification failed")]
    Ed25519VerifyFailed,
}

/// Encodes `bytes` as lowercase hexadecimal.
#[must_use]
pub fn hex_lower(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(DIGITS[usize::from(byte >> 4)] as char);
        out.push(DIGITS[usize::from(byte & 0x0f)] as char);
    }
    out
}

/// Fills `dest` with cryptographically secure random bytes from `aws-lc-rs`.
///
/// # Errors
/// Returns [`CryptoError::RandomFailed`] if the underlying CSPRNG fails.
pub fn fill_random(dest: &mut [u8]) -> Result<(), CryptoError> {
    let rng = SystemRandom::new();
    rng.fill(dest).map_err(|_| CryptoError::RandomFailed)
}

/// Computes a one-shot SHA-256 digest via `aws-lc-rs`.
#[must_use]
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut ctx = StreamingSha256::new();
    ctx.update(data);
    ctx.finalize()
}

/// Computes a one-shot lowercase hex SHA-256 digest via `aws-lc-rs`.
#[must_use]
pub fn sha256_hex(data: &[u8]) -> String {
    hex_lower(&sha256(data))
}

/// Streaming SHA-256 hasher for large weight files, GGUF shards, and manifests.
pub struct StreamingSha256 {
    ctx: Context,
}

impl std::fmt::Debug for StreamingSha256 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StreamingSha256").finish_non_exhaustive()
    }
}

impl Default for StreamingSha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl StreamingSha256 {
    /// Creates a new streaming SHA-256 hasher.
    #[must_use]
    pub fn new() -> Self {
        Self {
            ctx: Context::new(&SHA256),
        }
    }

    /// Feeds `chunk` into the running digest.
    pub fn update(&mut self, chunk: &[u8]) {
        self.ctx.update(chunk);
    }

    /// Finalizes and returns the 32-byte SHA-256 digest.
    #[must_use]
    pub fn finalize(self) -> [u8; 32] {
        let digest = self.ctx.finish();
        let mut out = [0u8; 32];
        out.copy_from_slice(digest.as_ref());
        out
    }

    /// Finalizes and returns the lowercase hex SHA-256 digest.
    #[must_use]
    pub fn finalize_hex(self) -> String {
        hex_lower(&self.finalize())
    }
}

/// Computes an HMAC-SHA-256 tag over `data` using `key` (minimum [`HMAC_SHA256_MIN_KEY_LEN`] bytes).
///
/// # Errors
/// Returns [`CryptoError::InvalidKey`] if `key.len() < HMAC_SHA256_MIN_KEY_LEN`.
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> Result<[u8; 32], CryptoError> {
    if key.len() < HMAC_SHA256_MIN_KEY_LEN {
        return Err(CryptoError::InvalidKey);
    }
    let signing_key = HmacKey::new(HMAC_SHA256, key);
    let tag = hmac::sign(&signing_key, data);
    let mut out = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
    Ok(out)
}

/// Verifies an HMAC-SHA-256 tag in constant time (minimum [`HMAC_SHA256_MIN_KEY_LEN`] bytes).
///
/// # Errors
/// Returns [`CryptoError::InvalidKey`] if `key` is shorter than [`HMAC_SHA256_MIN_KEY_LEN`], or
/// [`CryptoError::HmacMismatch`] if `expected_tag` does not match.
pub fn verify_hmac_sha256(key: &[u8], data: &[u8], expected_tag: &[u8]) -> Result<(), CryptoError> {
    if key.len() < HMAC_SHA256_MIN_KEY_LEN {
        return Err(CryptoError::InvalidKey);
    }
    let verify_key = HmacKey::new(HMAC_SHA256, key);
    hmac::verify(&verify_key, data, expected_tag).map_err(|_| CryptoError::HmacMismatch)
}

/// Encrypts `plaintext` with AES-256-GCM using AWS-LC's FIPS-approved internal randomized IV
/// generation (`RandomizedNonceKey`).
///
/// Returns `(generated_nonce, ciphertext_and_tag)`. The working buffer is zeroized automatically
/// if encryption fails.
///
/// # Errors
/// Returns [`CryptoError::InvalidKey`] or [`CryptoError::EncryptionFailed`] on failure.
pub fn aes256_gcm_seal(
    key: &[u8; AES256_GCM_KEY_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<([u8; AES256_GCM_NONCE_LEN], Vec<u8>), CryptoError> {
    let sealing_key =
        RandomizedNonceKey::new(&AES_256_GCM, key).map_err(|_| CryptoError::InvalidKey)?;
    let mut work = Zeroizing::new(Vec::with_capacity(
        plaintext.len().saturating_add(AES_256_GCM.tag_len()),
    ));
    work.extend_from_slice(plaintext);
    let nonce = sealing_key
        .seal_in_place_append_tag(Aad::from(aad), &mut *work)
        .map_err(|_| CryptoError::EncryptionFailed)?;
    let nonce_bytes: [u8; AES256_GCM_NONCE_LEN] = *nonce.as_ref();
    // Copy authenticated ciphertext out so `work` is zeroized on drop.
    let ciphertext = work.as_slice().to_vec();
    Ok((nonce_bytes, ciphertext))
}

/// Decrypts and authenticates an AES-256-GCM `ciphertext_and_tag` buffer.
/// Returns a [`Zeroizing<Vec<u8>>`] so decrypted plaintext is scrubbed on drop.
///
/// # Errors
/// Returns [`CryptoError::InvalidKey`] or [`CryptoError::DecryptionFailed`] if authentication fails.
pub fn aes256_gcm_open(
    key: &[u8; AES256_GCM_KEY_LEN],
    nonce: &[u8; AES256_GCM_NONCE_LEN],
    aad: &[u8],
    ciphertext_and_tag: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let opening_key =
        RandomizedNonceKey::new(&AES_256_GCM, key).map_err(|_| CryptoError::InvalidKey)?;
    let mut in_out = Zeroizing::new(ciphertext_and_tag.to_vec());
    let plain_len = {
        let plain = opening_key
            .open_in_place(
                Nonce::assume_unique_for_key(*nonce),
                Aad::from(aad),
                in_out.as_mut_slice(),
            )
            .map_err(|_| CryptoError::DecryptionFailed)?;
        plain.len()
    };
    in_out.truncate(plain_len);
    Ok(in_out)
}

/// Ephemeral or persisted Ed25519 key pair backed by `aws-lc-rs`.
pub struct Ed25519KeyPair {
    inner: AwsEd25519KeyPair,
}

impl std::fmt::Debug for Ed25519KeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ed25519KeyPair")
            .field("public_key_hex", &hex_lower(self.public_key_bytes()))
            .finish()
    }
}

impl Ed25519KeyPair {
    /// Generates a fresh Ed25519 key pair and returns `(keypair, pkcs8_der)`.
    ///
    /// # Errors
    /// Returns [`CryptoError::Ed25519KeyError`] if key generation fails.
    pub fn generate() -> Result<(Self, Zeroizing<Vec<u8>>), CryptoError> {
        let pkcs8 = AwsEd25519KeyPair::generate_pkcs8(&SystemRandom::new())
            .map_err(|_| CryptoError::Ed25519KeyError)?;
        let der = Zeroizing::new(pkcs8.as_ref().to_vec());
        let inner = AwsEd25519KeyPair::from_pkcs8(der.as_slice())
            .map_err(|_| CryptoError::Ed25519KeyError)?;
        Ok((Self { inner }, der))
    }

    /// Loads an Ed25519 key pair from PKCS#8 DER bytes.
    ///
    /// # Errors
    /// Returns [`CryptoError::Ed25519KeyError`] if `pkcs8_der` is malformed.
    pub fn from_pkcs8(pkcs8_der: &[u8]) -> Result<Self, CryptoError> {
        let inner =
            AwsEd25519KeyPair::from_pkcs8(pkcs8_der).map_err(|_| CryptoError::Ed25519KeyError)?;
        Ok(Self { inner })
    }

    /// Returns the raw 32-byte Ed25519 public key.
    #[must_use]
    pub fn public_key_bytes(&self) -> &[u8] {
        self.inner.public_key().as_ref()
    }

    /// Signs `message` and returns the 64-byte Ed25519 signature.
    #[must_use]
    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        let sig = self.inner.sign(message);
        let mut out = [0u8; 64];
        out.copy_from_slice(sig.as_ref());
        out
    }
}

/// Verifies an Ed25519 `signature` over `message` against a raw 32-byte `public_key`.
///
/// # Errors
/// Returns [`CryptoError::Ed25519VerifyFailed`] if verification fails.
pub fn ed25519_verify(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), CryptoError> {
    let verifier = UnparsedPublicKey::new(&ED25519, public_key);
    verifier
        .verify(message, signature)
        .map_err(|_| CryptoError::Ed25519VerifyFailed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_one_shot_and_streaming_match_rfc_vector() {
        let expected = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        assert_eq!(sha256_hex(b"abc"), expected);

        let mut streaming = StreamingSha256::new();
        streaming.update(b"a");
        streaming.update(b"bc");
        assert_eq!(streaming.finalize_hex(), expected);
    }

    #[test]
    fn hmac_sha256_rejects_short_keys_and_verifies_valid_tags() {
        assert_eq!(
            hmac_sha256(b"short", b"org-123"),
            Err(CryptoError::InvalidKey)
        );
        assert_eq!(
            verify_hmac_sha256(b"short", b"org-123", &[0u8; 32]),
            Err(CryptoError::InvalidKey)
        );

        let key = b"tenant-salt-key-at-least-16b";
        let tag = hmac_sha256(key, b"org-123");
        assert!(tag.is_ok());
        if let Ok(t) = tag {
            assert_eq!(verify_hmac_sha256(key, b"org-123", &t), Ok(()));
            assert_eq!(
                verify_hmac_sha256(key, b"org-999", &t),
                Err(CryptoError::HmacMismatch)
            );
        }
    }

    #[test]
    fn aes256_gcm_internal_iv_round_trip_and_aad_binding() {
        let mut key = [0u8; AES256_GCM_KEY_LEN];
        assert_eq!(fill_random(&mut key), Ok(()));

        let sealed_a = aes256_gcm_seal(&key, b"aad-v1", b"confidential payload");
        let sealed_b = aes256_gcm_seal(&key, b"aad-v1", b"confidential payload");
        assert!(sealed_a.is_ok());
        assert!(sealed_b.is_ok());
        if let (Ok((nonce_a, ct_a)), Ok((nonce_b, _ct_b))) = (sealed_a, sealed_b) {
            assert_ne!(nonce_a, nonce_b);
            let opened = aes256_gcm_open(&key, &nonce_a, b"aad-v1", &ct_a);
            assert!(opened.is_ok());
            if let Ok(plain) = opened {
                assert_eq!(plain.as_slice(), b"confidential payload");
            }
            assert_eq!(
                aes256_gcm_open(&key, &nonce_a, b"wrong-aad", &ct_a),
                Err(CryptoError::DecryptionFailed)
            );
        }
    }

    #[test]
    fn ed25519_sign_and_verify_round_trip() {
        let generated = Ed25519KeyPair::generate();
        assert!(generated.is_ok());
        if let Ok((kp, der)) = generated {
            let reloaded = Ed25519KeyPair::from_pkcs8(&der);
            assert!(reloaded.is_ok());
            if let Ok(kp2) = reloaded {
                assert_eq!(kp.public_key_bytes(), kp2.public_key_bytes());
                let sig = kp2.sign(b"oags-evidence-manifest-v1");
                assert_eq!(
                    ed25519_verify(kp.public_key_bytes(), b"oags-evidence-manifest-v1", &sig),
                    Ok(())
                );
                assert_eq!(
                    ed25519_verify(kp.public_key_bytes(), b"tampered", &sig),
                    Err(CryptoError::Ed25519VerifyFailed)
                );
            }
        }
    }
}
