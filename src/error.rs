//! Error types for PQ signature operations.

use thiserror::Error;

#[derive(Debug, Error)]
pub enum PqSigError {
    #[error("invalid base64 encoding: {0}")]
    Base64Decode(#[from] base64::DecodeError),

    #[error("invalid PQSig header format: expected 'key-name:base64-sig'")]
    InvalidHeaderFormat,

    #[error("PQ signature verification failed")]
    VerificationFailed,

    #[error("PQ public key verification failed (Ed25519 signature invalid)")]
    PublicKeyVerificationFailed,

    #[error("invalid PQ public key size: expected {expected} bytes, got {got}")]
    InvalidPublicKeySize { expected: usize, got: usize },

    #[error("invalid PQ signature size: expected {expected} bytes, got {got}")]
    InvalidSignatureSize { expected: usize, got: usize },

    #[error("invalid Ed25519 public key: {0}")]
    InvalidEd25519Key(String),

    #[error("invalid Ed25519 signature: {0}")]
    InvalidEd25519Signature(String),

    #[error("missing required narinfo field: {0}")]
    MissingNarinfoField(&'static str),

    #[error("no PQSig header found in narinfo")]
    NoPqSigHeader,

    #[error("invalid hash format")]
    InvalidHash,
}
