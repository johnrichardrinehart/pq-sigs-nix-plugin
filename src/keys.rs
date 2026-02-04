//! PQ key types and Ed25519-signed public key distribution.

use crate::error::PqSigError;
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use ed25519_dalek::{Signature as Ed25519Signature, Verifier, VerifyingKey};
use fips204::ml_dsa_44::{self, PrivateKey as PrivateKey44, PublicKey as PublicKey44};
use fips204::ml_dsa_65::{self, PrivateKey as PrivateKey65, PublicKey as PublicKey65};
use fips204::ml_dsa_87::{self, PrivateKey as PrivateKey87, PublicKey as PublicKey87};
use fips204::traits::{SerDes, Signer, Verifier as MlDsaVerifier};

/// Algorithm variant for post-quantum signatures.
///
/// All three NIST-standardized ML-DSA security levels are supported:
/// - Dilithium2 (ML-DSA-44): ~128-bit security, smallest keys/signatures
/// - Dilithium3 (ML-DSA-65): ~192-bit security (recommended default)
/// - Dilithium5 (ML-DSA-87): ~256-bit security, largest keys/signatures
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum PqAlgorithm {
    /// Dilithium2 (ML-DSA-44): ~128-bit security, 2420-byte signatures
    Dilithium2,
    /// Dilithium3 (ML-DSA-65): ~192-bit security, 3309-byte signatures
    #[default]
    Dilithium3,
    /// Dilithium5 (ML-DSA-87): ~256-bit security, 4627-byte signatures
    Dilithium5,
}

impl PqAlgorithm {
    /// Parse algorithm from string (case-insensitive).
    pub fn from_str(s: &str) -> Option<Self> {
        match s.to_lowercase().as_str() {
            "dilithium2" | "ml-dsa-44" | "d2" | "44" => Some(Self::Dilithium2),
            "dilithium3" | "ml-dsa-65" | "d3" | "65" => Some(Self::Dilithium3),
            "dilithium5" | "ml-dsa-87" | "d5" | "87" => Some(Self::Dilithium5),
            _ => None,
        }
    }

    /// Get the algorithm name for display.
    pub fn name(&self) -> &'static str {
        match self {
            Self::Dilithium2 => "Dilithium2",
            Self::Dilithium3 => "Dilithium3",
            Self::Dilithium5 => "Dilithium5",
        }
    }

    /// Get the NIST standard name.
    pub fn nist_name(&self) -> &'static str {
        match self {
            Self::Dilithium2 => "ML-DSA-44",
            Self::Dilithium3 => "ML-DSA-65",
            Self::Dilithium5 => "ML-DSA-87",
        }
    }

    /// Public key size in bytes.
    pub fn public_key_size(&self) -> usize {
        match self {
            Self::Dilithium2 => 1312,
            Self::Dilithium3 => 1952,
            Self::Dilithium5 => 2592,
        }
    }

    /// Secret key size in bytes.
    pub fn secret_key_size(&self) -> usize {
        match self {
            Self::Dilithium2 => 2560,
            Self::Dilithium3 => 4032,
            Self::Dilithium5 => 4896,
        }
    }

    /// Signature size in bytes.
    pub fn signature_size(&self) -> usize {
        match self {
            Self::Dilithium2 => 2420,
            Self::Dilithium3 => 3309,
            Self::Dilithium5 => 4627,
        }
    }

    /// Detect algorithm from public key size.
    pub fn from_public_key_size(size: usize) -> Option<Self> {
        match size {
            1312 => Some(Self::Dilithium2),
            1952 => Some(Self::Dilithium3),
            2592 => Some(Self::Dilithium5),
            _ => None,
        }
    }

    /// Detect algorithm from secret key size.
    pub fn from_secret_key_size(size: usize) -> Option<Self> {
        match size {
            2560 => Some(Self::Dilithium2),
            4032 => Some(Self::Dilithium3),
            4896 => Some(Self::Dilithium5),
            _ => None,
        }
    }

    /// Detect algorithm from signature size.
    pub fn from_signature_size(size: usize) -> Option<Self> {
        match size {
            2420 => Some(Self::Dilithium2),
            3309 => Some(Self::Dilithium3),
            4627 => Some(Self::Dilithium5),
            _ => None,
        }
    }

    /// List all supported algorithms.
    pub fn all() -> &'static [Self] {
        &[Self::Dilithium2, Self::Dilithium3, Self::Dilithium5]
    }
}

impl std::fmt::Display for PqAlgorithm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} ({})", self.name(), self.nist_name())
    }
}

// Keep old constant for backwards compatibility
/// PQ public key size for ML-DSA-65 (Dilithium3).
pub const PQ_PUBLIC_KEY_SIZE: usize = 1952;

/// Internal key storage that can hold any algorithm variant.
#[derive(Clone)]
enum PublicKeyInner {
    D2(PublicKey44),
    D3(PublicKey65),
    D5(PublicKey87),
}

enum PrivateKeyInner {
    D2(PrivateKey44),
    D3(PrivateKey65),
    D5(PrivateKey87),
}

/// A post-quantum public key (Dilithium2, Dilithium3, or Dilithium5).
#[derive(Clone)]
pub struct PqPublicKey {
    key: PublicKeyInner,
    /// Key name (e.g., "cache.example.org-pq-1")
    pub name: String,
    /// Algorithm variant
    pub algorithm: PqAlgorithm,
}

impl PqPublicKey {
    /// Create a new PQ public key from raw bytes.
    /// Auto-detects algorithm from key size.
    pub fn from_bytes(name: impl Into<String>, bytes: &[u8]) -> Result<Self, PqSigError> {
        let algorithm = PqAlgorithm::from_public_key_size(bytes.len()).ok_or(
            PqSigError::InvalidPublicKeySize {
                expected: PQ_PUBLIC_KEY_SIZE, // Use D3 as reference in error
                got: bytes.len(),
            },
        )?;

        Self::from_bytes_with_algorithm(name, bytes, algorithm)
    }

    /// Create a new PQ public key from raw bytes with explicit algorithm.
    pub fn from_bytes_with_algorithm(
        name: impl Into<String>,
        bytes: &[u8],
        algorithm: PqAlgorithm,
    ) -> Result<Self, PqSigError> {
        let expected_size = algorithm.public_key_size();
        if bytes.len() != expected_size {
            return Err(PqSigError::InvalidPublicKeySize {
                expected: expected_size,
                got: bytes.len(),
            });
        }

        let key = match algorithm {
            PqAlgorithm::Dilithium2 => {
                let mut arr = [0u8; 1312];
                arr.copy_from_slice(bytes);
                PublicKeyInner::D2(
                    PublicKey44::try_from_bytes(arr).map_err(|_| PqSigError::InvalidPublicKeySize {
                        expected: expected_size,
                        got: bytes.len(),
                    })?,
                )
            }
            PqAlgorithm::Dilithium3 => {
                let mut arr = [0u8; 1952];
                arr.copy_from_slice(bytes);
                PublicKeyInner::D3(
                    PublicKey65::try_from_bytes(arr).map_err(|_| PqSigError::InvalidPublicKeySize {
                        expected: expected_size,
                        got: bytes.len(),
                    })?,
                )
            }
            PqAlgorithm::Dilithium5 => {
                let mut arr = [0u8; 2592];
                arr.copy_from_slice(bytes);
                PublicKeyInner::D5(
                    PublicKey87::try_from_bytes(arr).map_err(|_| PqSigError::InvalidPublicKeySize {
                        expected: expected_size,
                        got: bytes.len(),
                    })?,
                )
            }
        };

        Ok(Self {
            key,
            name: name.into(),
            algorithm,
        })
    }

    /// Decode a PQ public key from base64.
    /// Auto-detects algorithm from decoded key size.
    pub fn from_base64(name: impl Into<String>, b64: &str) -> Result<Self, PqSigError> {
        let bytes = BASE64.decode(b64)?;
        Self::from_bytes(name, &bytes)
    }

    /// Verify a signature over the given message.
    pub fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), PqSigError> {
        let expected_size = self.algorithm.signature_size();
        if signature.len() != expected_size {
            return Err(PqSigError::InvalidSignatureSize {
                expected: expected_size,
                got: signature.len(),
            });
        }

        // Empty context - FIPS-204 allows application-specific context strings,
        // but we don't use one for narinfo signatures.
        let ctx: &[u8] = b"";

        let valid = match &self.key {
            PublicKeyInner::D2(pk) => {
                let mut sig_arr = [0u8; 2420];
                sig_arr.copy_from_slice(signature);
                pk.verify(message, &sig_arr, ctx)
            }
            PublicKeyInner::D3(pk) => {
                let mut sig_arr = [0u8; 3309];
                sig_arr.copy_from_slice(signature);
                pk.verify(message, &sig_arr, ctx)
            }
            PublicKeyInner::D5(pk) => {
                let mut sig_arr = [0u8; 4627];
                sig_arr.copy_from_slice(signature);
                pk.verify(message, &sig_arr, ctx)
            }
        };

        if valid {
            Ok(())
        } else {
            Err(PqSigError::VerificationFailed)
        }
    }

    /// Verify a base64-encoded signature.
    pub fn verify_base64(&self, message: &[u8], sig_b64: &str) -> Result<(), PqSigError> {
        let sig_bytes = BASE64.decode(sig_b64)?;
        self.verify(message, &sig_bytes)
    }

    /// Encode the public key as base64.
    pub fn to_base64(&self) -> String {
        match &self.key {
            PublicKeyInner::D2(pk) => BASE64.encode(pk.clone().into_bytes()),
            PublicKeyInner::D3(pk) => BASE64.encode(pk.clone().into_bytes()),
            PublicKeyInner::D5(pk) => BASE64.encode(pk.clone().into_bytes()),
        }
    }

    /// Get raw bytes of the public key.
    pub fn to_bytes(&self) -> Vec<u8> {
        match &self.key {
            PublicKeyInner::D2(pk) => pk.clone().into_bytes().to_vec(),
            PublicKeyInner::D3(pk) => pk.clone().into_bytes().to_vec(),
            PublicKeyInner::D5(pk) => pk.clone().into_bytes().to_vec(),
        }
    }

    /// Get the key in Nix-style format: `name:base64`
    pub fn to_nix_format(&self) -> String {
        format!("{}:{}", self.name, self.to_base64())
    }
}

/// A post-quantum secret key (Dilithium2, Dilithium3, or Dilithium5) for signing.
pub struct PqSecretKey {
    key: PrivateKeyInner,
    pub name: String,
    pub algorithm: PqAlgorithm,
}

impl PqSecretKey {
    /// Generate a new random keypair with default algorithm (Dilithium3).
    pub fn generate(name: impl Into<String>) -> (Self, PqPublicKey) {
        Self::generate_with_algorithm(name, PqAlgorithm::default())
    }

    /// Generate a new random keypair with specified algorithm.
    pub fn generate_with_algorithm(
        name: impl Into<String>,
        algorithm: PqAlgorithm,
    ) -> (Self, PqPublicKey) {
        let name = name.into();
        match algorithm {
            PqAlgorithm::Dilithium2 => {
                let (pk, sk) = ml_dsa_44::try_keygen().expect("RNG failure");
                (
                    Self {
                        key: PrivateKeyInner::D2(sk),
                        name: name.clone(),
                        algorithm,
                    },
                    PqPublicKey {
                        key: PublicKeyInner::D2(pk),
                        name,
                        algorithm,
                    },
                )
            }
            PqAlgorithm::Dilithium3 => {
                let (pk, sk) = ml_dsa_65::try_keygen().expect("RNG failure");
                (
                    Self {
                        key: PrivateKeyInner::D3(sk),
                        name: name.clone(),
                        algorithm,
                    },
                    PqPublicKey {
                        key: PublicKeyInner::D3(pk),
                        name,
                        algorithm,
                    },
                )
            }
            PqAlgorithm::Dilithium5 => {
                let (pk, sk) = ml_dsa_87::try_keygen().expect("RNG failure");
                (
                    Self {
                        key: PrivateKeyInner::D5(sk),
                        name: name.clone(),
                        algorithm,
                    },
                    PqPublicKey {
                        key: PublicKeyInner::D5(pk),
                        name,
                        algorithm,
                    },
                )
            }
        }
    }

    /// Generate a new random keypair, also returning the raw secret key bytes.
    pub fn generate_with_bytes(name: impl Into<String>) -> (Self, PqPublicKey, Vec<u8>) {
        Self::generate_with_bytes_and_algorithm(name, PqAlgorithm::default())
    }

    /// Generate a new random keypair with specified algorithm, returning raw bytes.
    pub fn generate_with_bytes_and_algorithm(
        name: impl Into<String>,
        algorithm: PqAlgorithm,
    ) -> (Self, PqPublicKey, Vec<u8>) {
        let name = name.into();
        match algorithm {
            PqAlgorithm::Dilithium2 => {
                let (pk, sk) = ml_dsa_44::try_keygen().expect("RNG failure");
                let sk_bytes = sk.clone().into_bytes().to_vec();
                (
                    Self {
                        key: PrivateKeyInner::D2(sk),
                        name: name.clone(),
                        algorithm,
                    },
                    PqPublicKey {
                        key: PublicKeyInner::D2(pk),
                        name,
                        algorithm,
                    },
                    sk_bytes,
                )
            }
            PqAlgorithm::Dilithium3 => {
                let (pk, sk) = ml_dsa_65::try_keygen().expect("RNG failure");
                let sk_bytes = sk.clone().into_bytes().to_vec();
                (
                    Self {
                        key: PrivateKeyInner::D3(sk),
                        name: name.clone(),
                        algorithm,
                    },
                    PqPublicKey {
                        key: PublicKeyInner::D3(pk),
                        name,
                        algorithm,
                    },
                    sk_bytes,
                )
            }
            PqAlgorithm::Dilithium5 => {
                let (pk, sk) = ml_dsa_87::try_keygen().expect("RNG failure");
                let sk_bytes = sk.clone().into_bytes().to_vec();
                (
                    Self {
                        key: PrivateKeyInner::D5(sk),
                        name: name.clone(),
                        algorithm,
                    },
                    PqPublicKey {
                        key: PublicKeyInner::D5(pk),
                        name,
                        algorithm,
                    },
                    sk_bytes,
                )
            }
        }
    }

    /// Create a Dilithium2 secret key from raw components.
    pub fn from_raw_d2(name: String, key: PrivateKey44) -> Self {
        Self {
            key: PrivateKeyInner::D2(key),
            name,
            algorithm: PqAlgorithm::Dilithium2,
        }
    }

    /// Create a Dilithium3 secret key from raw components.
    pub fn from_raw_d3(name: String, key: PrivateKey65) -> Self {
        Self {
            key: PrivateKeyInner::D3(key),
            name,
            algorithm: PqAlgorithm::Dilithium3,
        }
    }

    /// Create a Dilithium5 secret key from raw components.
    pub fn from_raw_d5(name: String, key: PrivateKey87) -> Self {
        Self {
            key: PrivateKeyInner::D5(key),
            name,
            algorithm: PqAlgorithm::Dilithium5,
        }
    }

    /// Sign a message.
    pub fn sign(&self, message: &[u8]) -> Vec<u8> {
        // Empty context - matches verification
        let ctx: &[u8] = b"";
        match &self.key {
            PrivateKeyInner::D2(sk) => sk.try_sign(message, ctx).expect("signing failed").to_vec(),
            PrivateKeyInner::D3(sk) => sk.try_sign(message, ctx).expect("signing failed").to_vec(),
            PrivateKeyInner::D5(sk) => sk.try_sign(message, ctx).expect("signing failed").to_vec(),
        }
    }

    /// Sign a message and return base64-encoded signature.
    pub fn sign_base64(&self, message: &[u8]) -> String {
        BASE64.encode(self.sign(message))
    }

    /// Sign and format as Nix-style: `name:base64sig`
    pub fn sign_nix_format(&self, message: &[u8]) -> String {
        format!("{}:{}", self.name, self.sign_base64(message))
    }
}

/// A PQ public key signed by an Ed25519 key for trust bootstrapping.
///
/// The server signs `{pq_public_key_bytes}` with its Ed25519 key.
/// Clients verify this signature using the Ed25519 key they already trust
/// (from Nix's trusted-public-keys).
pub struct SignedPqPublicKey {
    /// The PQ public key.
    pub pq_key: PqPublicKey,
    /// Ed25519 signature over the PQ public key bytes.
    pub ed25519_signature: Vec<u8>,
    /// Name of the Ed25519 key that signed this (for lookup).
    pub ed25519_key_name: String,
}

impl SignedPqPublicKey {
    /// Verify the Ed25519 signature and return the trusted PQ public key.
    pub fn verify(&self, ed25519_public_key: &[u8; 32]) -> Result<&PqPublicKey, PqSigError> {
        let verifying_key = VerifyingKey::from_bytes(ed25519_public_key)
            .map_err(|e| PqSigError::InvalidEd25519Key(e.to_string()))?;

        let signature = Ed25519Signature::from_slice(&self.ed25519_signature)
            .map_err(|e| PqSigError::InvalidEd25519Signature(e.to_string()))?;

        let pq_key_bytes = self.pq_key.to_bytes();

        verifying_key
            .verify(&pq_key_bytes, &signature)
            .map_err(|_| PqSigError::PublicKeyVerificationFailed)?;

        Ok(&self.pq_key)
    }
}
