//! Pluggable signature backends shared by the COSE, Data Integrity and
//! agent-payload signing helpers (moxml/canon-rs#64, #65, #66).
//!
//! canon performs **no key management**: every helper computes a
//! canonical preimage or signing-input structure and delegates the
//! cryptographic operation to a caller-supplied [`Backend`]. The backend
//! receives opaque key bytes and returns raw signature bytes; it can wrap
//! a software library, a HSM or a remote signer.
//!
//! The crate ships one non-cryptographic backend, [`TestBackend`], for
//! structural conformance tests and for the wasm/C ABI create/verify
//! round-trips. It MUST NOT be used to produce or check real
//! signatures: its "signatures" are a deterministic keyed digest over the
//! algorithm name, key bytes and data.

use sha2::{Digest, Sha512};

use crate::error::Result;

/// A signature algorithm understood by canon's signing helpers.
///
/// The canonical lowercase [`SignatureAlgorithm::name`] is the algorithm
/// identifier passed to [`Backend::sign`] and [`Backend::verify`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SignatureAlgorithm {
    /// Ed25519 (RFC 8032); COSE `EdDSA` (-8), JWS `EdDSA`.
    Ed25519,
    /// ECDSA over P-256 with SHA-256; COSE `ES256` (-7), JWS `ES256`.
    Es256,
    /// ECDSA over P-384 with SHA-384; COSE `ES384` (-35), JWS `ES384`.
    Es384,
    /// ECDSA over P-521 with SHA-512; COSE `ES512` (-36), JWS `ES512`.
    Es512,
    /// RSASSA-PKCS1-v1_5 with SHA-256; COSE `RS256` (-257), JWS `RS256`.
    Rs256,
    /// RSASSA-PKCS1-v1_5 with SHA-384; COSE `RS384` (-258), JWS `RS384`.
    Rs384,
    /// RSASSA-PKCS1-v1_5 with SHA-512; COSE `RS512` (-259), JWS `RS512`.
    Rs512,
    /// RSASSA-PSS with SHA-256; COSE `PS256` (-37), JWS `PS256`.
    Ps256,
    /// RSASSA-PSS with SHA-384; COSE `PS384` (-38), JWS `PS384`.
    Ps384,
    /// RSASSA-PSS with SHA-512; COSE `PS512` (-39), JWS `PS512`.
    Ps512,
    /// ML-DSA-44 (FIPS 204).
    MlDsa44,
    /// ML-DSA-65 (FIPS 204).
    MlDsa65,
    /// ML-DSA-87 (FIPS 204).
    MlDsa87,
    /// SLH-DSA-SHA2-128s (FIPS 205).
    SlhDsa128,
    /// SLH-DSA-SHA2-192s (FIPS 205).
    SlhDsa192,
    /// SLH-DSA-SHA2-256s (FIPS 205).
    SlhDsa256,
}

impl SignatureAlgorithm {
    /// The canonical lowercase algorithm name handed to a [`Backend`].
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            SignatureAlgorithm::Ed25519 => "ed25519",
            SignatureAlgorithm::Es256 => "es256",
            SignatureAlgorithm::Es384 => "es384",
            SignatureAlgorithm::Es512 => "es512",
            SignatureAlgorithm::Rs256 => "rs256",
            SignatureAlgorithm::Rs384 => "rs384",
            SignatureAlgorithm::Rs512 => "rs512",
            SignatureAlgorithm::Ps256 => "ps256",
            SignatureAlgorithm::Ps384 => "ps384",
            SignatureAlgorithm::Ps512 => "ps512",
            SignatureAlgorithm::MlDsa44 => "mldsa44",
            SignatureAlgorithm::MlDsa65 => "mldsa65",
            SignatureAlgorithm::MlDsa87 => "mldsa87",
            SignatureAlgorithm::SlhDsa128 => "slhdsa128",
            SignatureAlgorithm::SlhDsa192 => "slhdsa192",
            SignatureAlgorithm::SlhDsa256 => "slhdsa256",
        }
    }

    /// The JWS `alg` header name for this algorithm, when JWS defines one.
    #[must_use]
    pub const fn jws_name(self) -> Option<&'static str> {
        match self {
            SignatureAlgorithm::Ed25519 => Some("EdDSA"),
            SignatureAlgorithm::Es256 => Some("ES256"),
            SignatureAlgorithm::Es384 => Some("ES384"),
            SignatureAlgorithm::Es512 => Some("ES512"),
            SignatureAlgorithm::Rs256 => Some("RS256"),
            SignatureAlgorithm::Rs384 => Some("RS384"),
            SignatureAlgorithm::Rs512 => Some("RS512"),
            SignatureAlgorithm::Ps256 => Some("PS256"),
            SignatureAlgorithm::Ps384 => Some("PS384"),
            SignatureAlgorithm::Ps512 => Some("PS512"),
            _ => None,
        }
    }

    /// The COSE algorithm identifier for this algorithm, when COSE
    /// defines one.
    #[must_use]
    pub const fn cose_id(self) -> Option<i64> {
        match self {
            SignatureAlgorithm::Es256 => Some(-7),
            SignatureAlgorithm::Ed25519 => Some(-8),
            SignatureAlgorithm::Es384 => Some(-35),
            SignatureAlgorithm::Es512 => Some(-36),
            SignatureAlgorithm::Ps256 => Some(-37),
            SignatureAlgorithm::Ps384 => Some(-38),
            SignatureAlgorithm::Ps512 => Some(-39),
            SignatureAlgorithm::Rs256 => Some(-257),
            SignatureAlgorithm::Rs384 => Some(-258),
            SignatureAlgorithm::Rs512 => Some(-259),
            _ => None,
        }
    }

    /// Resolves a COSE algorithm identifier (for example `-8` for
    /// EdDSA) to its algorithm.
    #[must_use]
    pub const fn from_cose_id(id: i64) -> Option<Self> {
        match id {
            -7 => Some(SignatureAlgorithm::Es256),
            -8 => Some(SignatureAlgorithm::Ed25519),
            -35 => Some(SignatureAlgorithm::Es384),
            -36 => Some(SignatureAlgorithm::Es512),
            -37 => Some(SignatureAlgorithm::Ps256),
            -38 => Some(SignatureAlgorithm::Ps384),
            -39 => Some(SignatureAlgorithm::Ps512),
            -257 => Some(SignatureAlgorithm::Rs256),
            -258 => Some(SignatureAlgorithm::Rs384),
            -259 => Some(SignatureAlgorithm::Rs512),
            _ => None,
        }
    }

    /// Resolves a JWS `alg` header value (for example `"EdDSA"` or
    /// `"ES256"`) to its algorithm.
    #[must_use]
    pub const fn from_jws_name(name: &str) -> Option<Self> {
        match name.as_bytes() {
            b"EdDSA" => Some(SignatureAlgorithm::Ed25519),
            b"ES256" => Some(SignatureAlgorithm::Es256),
            b"ES384" => Some(SignatureAlgorithm::Es384),
            b"ES512" => Some(SignatureAlgorithm::Es512),
            b"RS256" => Some(SignatureAlgorithm::Rs256),
            b"RS384" => Some(SignatureAlgorithm::Rs384),
            b"RS512" => Some(SignatureAlgorithm::Rs512),
            b"PS256" => Some(SignatureAlgorithm::Ps256),
            b"PS384" => Some(SignatureAlgorithm::Ps384),
            b"PS512" => Some(SignatureAlgorithm::Ps512),
            _ => None,
        }
    }

    /// Resolves any canon algorithm spelling: the canonical lowercase
    /// name, a JWS `alg` name, or a Data Integrity algorithm name.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        const ALL: [SignatureAlgorithm; 16] = [
            SignatureAlgorithm::Ed25519,
            SignatureAlgorithm::Es256,
            SignatureAlgorithm::Es384,
            SignatureAlgorithm::Es512,
            SignatureAlgorithm::Rs256,
            SignatureAlgorithm::Rs384,
            SignatureAlgorithm::Rs512,
            SignatureAlgorithm::Ps256,
            SignatureAlgorithm::Ps384,
            SignatureAlgorithm::Ps512,
            SignatureAlgorithm::MlDsa44,
            SignatureAlgorithm::MlDsa65,
            SignatureAlgorithm::MlDsa87,
            SignatureAlgorithm::SlhDsa128,
            SignatureAlgorithm::SlhDsa192,
            SignatureAlgorithm::SlhDsa256,
        ];
        ALL.iter()
            .copied()
            .find(|algorithm| algorithm.name() == name || algorithm.jws_name() == Some(name))
    }

    /// The fixed raw signature size in bytes for algorithms whose
    /// signature length is fixed (Ed25519, ECDSA raw `r || s`, ML-DSA
    /// and SLH-DSA). RSA/PS signatures are modulus-sized and return
    /// `None`.
    #[must_use]
    pub const fn signature_size(self) -> Option<usize> {
        match self {
            SignatureAlgorithm::Ed25519 => Some(64),
            SignatureAlgorithm::Es256 => Some(64),
            SignatureAlgorithm::Es384 => Some(96),
            SignatureAlgorithm::Es512 => Some(132),
            SignatureAlgorithm::MlDsa44 => Some(2420),
            SignatureAlgorithm::MlDsa65 => Some(3309),
            SignatureAlgorithm::MlDsa87 => Some(4627),
            SignatureAlgorithm::SlhDsa128 => Some(7856),
            SignatureAlgorithm::SlhDsa192 => Some(16_224),
            SignatureAlgorithm::SlhDsa256 => Some(29_792),
            SignatureAlgorithm::Rs256
            | SignatureAlgorithm::Rs384
            | SignatureAlgorithm::Rs512
            | SignatureAlgorithm::Ps256
            | SignatureAlgorithm::Ps384
            | SignatureAlgorithm::Ps512 => None,
        }
    }

    /// The raw public-key size in bytes for algorithms whose public-key
    /// encoding has a fixed size (Ed25519, uncompressed EC coordinates,
    /// ML-DSA and SLH-DSA). RSA/PS public keys are DER/encoded blobs and
    /// return `None`.
    #[must_use]
    pub const fn public_key_size(self) -> Option<usize> {
        match self {
            SignatureAlgorithm::Ed25519 => Some(32),
            SignatureAlgorithm::Es256 => Some(64),
            SignatureAlgorithm::Es384 => Some(96),
            SignatureAlgorithm::Es512 => Some(132),
            SignatureAlgorithm::MlDsa44 => Some(1312),
            SignatureAlgorithm::MlDsa65 => Some(1952),
            SignatureAlgorithm::MlDsa87 => Some(2592),
            SignatureAlgorithm::SlhDsa128 => Some(32),
            SignatureAlgorithm::SlhDsa192 => Some(48),
            SignatureAlgorithm::SlhDsa256 => Some(64),
            SignatureAlgorithm::Rs256
            | SignatureAlgorithm::Rs384
            | SignatureAlgorithm::Rs512
            | SignatureAlgorithm::Ps256
            | SignatureAlgorithm::Ps384
            | SignatureAlgorithm::Ps512 => None,
        }
    }
}

/// A pluggable signature backend: canon's signing helpers own the
/// preimage and structure bytes, the backend owns the cryptography and
/// any key handling.
///
/// `private_key` and `public_key` are opaque byte strings chosen by the
/// caller (for example a raw seed, a serialized key handle or an HSM
/// reference). `data` is the exact preimage / signing input / signature
/// structure to sign or verify. Signatures are raw bytes in the
/// algorithm's wire form (RFC 7518 raw `r || s` for ECDSA, RFC 8032 for
/// Ed25519, FIPS 204/205 pure signatures for ML-DSA/SLH-DSA).
pub trait Backend {
    /// Signs `data` with `private_key` under `algorithm`, returning the
    /// raw signature bytes.
    ///
    /// # Errors
    ///
    /// Returns an [`Error`] when the backend refuses the algorithm, the
    /// key or the operation.
    fn sign(
        &self,
        algorithm: SignatureAlgorithm,
        data: &[u8],
        private_key: &[u8],
    ) -> Result<Vec<u8>>;

    /// Verifies `signature` over `data` under `algorithm` with
    /// `public_key`.
    ///
    /// # Errors
    ///
    /// Returns an [`Error`] when the backend refuses the algorithm or the
    /// key; a well-formed but non-matching signature returns `Ok(false)`.
    fn verify(
        &self,
        algorithm: SignatureAlgorithm,
        data: &[u8],
        signature: &[u8],
        public_key: &[u8],
    ) -> Result<bool>;

    /// Derives the raw public-key bytes for `private_key` (used when a
    /// caller omits an explicit public key, for example in
    /// [`crate::agent_payload::signed_receipt::sign`]).
    ///
    /// # Errors
    ///
    /// Returns an [`Error`] when the backend cannot derive a public key
    /// for the algorithm or the key is invalid.
    fn public_key(&self, algorithm: SignatureAlgorithm, private_key: &[u8]) -> Result<Vec<u8>>;
}

/// A non-cryptographic deterministic backend for structural conformance
/// tests and wasm/C ABI create/verify smoke tests.
///
/// **Not a cryptographic signature scheme.** [`TestBackend::sign`]
/// derives the public-key bytes from the private key (via
/// [`Backend::public_key`]) and computes a keyed SHA-512 expansion of the
/// algorithm name, public key and data, truncated to the algorithm's
/// signature size (256 bytes for RSA/PS). [`TestBackend::verify`]
/// recomputes the same expansion from the supplied public key. It
/// detects any change to the data, signature, key or algorithm, which is
/// enough to exercise detached payloads, external AAD, tamper rejection
/// and multi-section structures, but it provides **no** security.
#[derive(Debug, Clone, Copy, Default)]
pub struct TestBackend;

impl TestBackend {
    fn expansion(
        algorithm: SignatureAlgorithm,
        public_key: &[u8],
        data: &[u8],
        length: usize,
    ) -> Vec<u8> {
        let mut out = Vec::with_capacity(length.div_ceil(64) * 64);
        let mut counter = 0u64;
        while out.len() < length {
            let mut hasher = Sha512::new();
            hasher.update(b"canon-test-backend-v1");
            hasher.update(algorithm.name().as_bytes());
            hasher.update(counter.to_le_bytes());
            hasher.update((public_key.len() as u64).to_le_bytes());
            hasher.update(public_key);
            hasher.update((data.len() as u64).to_le_bytes());
            hasher.update(data);
            out.extend_from_slice(&hasher.finalize());
            counter += 1;
        }
        out.truncate(length);
        out
    }

    fn derived_public_key(algorithm: SignatureAlgorithm, private_key: &[u8]) -> Vec<u8> {
        let length = algorithm.public_key_size().unwrap_or(32);
        Self::expansion(algorithm, b"private", private_key, length)
    }
}

impl Backend for TestBackend {
    fn sign(
        &self,
        algorithm: SignatureAlgorithm,
        data: &[u8],
        private_key: &[u8],
    ) -> Result<Vec<u8>> {
        let public_key = Self::derived_public_key(algorithm, private_key);
        let length = algorithm.signature_size().unwrap_or(256);
        Ok(Self::expansion(algorithm, &public_key, data, length))
    }

    fn verify(
        &self,
        algorithm: SignatureAlgorithm,
        data: &[u8],
        signature: &[u8],
        public_key: &[u8],
    ) -> Result<bool> {
        let length = algorithm.signature_size().unwrap_or(256);
        if signature.len() != length {
            return Ok(false);
        }
        let expected = Self::expansion(algorithm, public_key, data, length);
        Ok(equal_bytes(signature, &expected))
    }

    fn public_key(&self, algorithm: SignatureAlgorithm, private_key: &[u8]) -> Result<Vec<u8>> {
        Ok(Self::derived_public_key(algorithm, private_key))
    }
}

/// Constant-time byte comparison for signature checks.
#[must_use]
pub fn equal_bytes(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0u8;
    for (a, b) in left.iter().zip(right.iter()) {
        difference |= a ^ b;
    }
    difference == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn algorithm_metadata_is_consistent() {
        for algorithm in [
            SignatureAlgorithm::Ed25519,
            SignatureAlgorithm::Es256,
            SignatureAlgorithm::Es384,
            SignatureAlgorithm::Es512,
            SignatureAlgorithm::Rs256,
            SignatureAlgorithm::Rs384,
            SignatureAlgorithm::Rs512,
            SignatureAlgorithm::Ps256,
            SignatureAlgorithm::Ps384,
            SignatureAlgorithm::Ps512,
            SignatureAlgorithm::MlDsa44,
            SignatureAlgorithm::MlDsa65,
            SignatureAlgorithm::MlDsa87,
            SignatureAlgorithm::SlhDsa128,
            SignatureAlgorithm::SlhDsa192,
            SignatureAlgorithm::SlhDsa256,
        ] {
            assert_eq!(
                SignatureAlgorithm::from_name(algorithm.name()),
                Some(algorithm)
            );
            if let Some(jws) = algorithm.jws_name() {
                assert_eq!(SignatureAlgorithm::from_jws_name(jws), Some(algorithm));
            }
            if let Some(id) = algorithm.cose_id() {
                assert_eq!(SignatureAlgorithm::from_cose_id(id), Some(algorithm));
            }
        }
        assert_eq!(SignatureAlgorithm::from_cose_id(-999), None);
        assert_eq!(SignatureAlgorithm::from_jws_name("none"), None);
    }

    #[test]
    fn test_backend_round_trips_and_rejects_tampering() {
        let backend = TestBackend;
        for algorithm in [
            SignatureAlgorithm::Ed25519,
            SignatureAlgorithm::Es256,
            SignatureAlgorithm::MlDsa65,
            SignatureAlgorithm::SlhDsa128,
        ] {
            let private = [7u8; 32];
            let public = backend.public_key(algorithm, &private).expect("derive");
            let signature = backend.sign(algorithm, b"data", &private).expect("sign");
            assert_eq!(
                signature.len(),
                algorithm.signature_size().expect("fixed size")
            );
            assert!(backend
                .verify(algorithm, b"data", &signature, &public)
                .expect("verify"));
            assert!(!backend
                .verify(algorithm, b"other", &signature, &public)
                .expect("verify"));
            assert!(!backend
                .verify(algorithm, b"data", &signature, &[0u8; 32])
                .expect("verify"));
        }
        // The algorithm name is bound into the signature.
        let private = [7u8; 32];
        let public = backend
            .public_key(SignatureAlgorithm::Ed25519, &private)
            .expect("derive");
        let signature = backend
            .sign(SignatureAlgorithm::Ed25519, b"data", &private)
            .expect("sign");
        assert!(!backend
            .verify(SignatureAlgorithm::MlDsa44, b"data", &signature, &public)
            .expect("verify"));
    }

    #[test]
    fn equal_bytes_is_length_and_content_sensitive() {
        assert!(equal_bytes(b"abc", b"abc"));
        assert!(!equal_bytes(b"abc", b"abd"));
        assert!(!equal_bytes(b"abc", b"ab"));
    }
}
