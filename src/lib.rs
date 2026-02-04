//! Post-quantum signature verification for neocache.
//!
//! This crate provides ML-DSA (FIPS-204, formerly Dilithium) signature
//! verification for Nix narinfo files. It allows neocache to verify
//! post-quantum signatures before Nix performs its standard Ed25519 check,
//! providing defense-in-depth against future quantum attacks.
//!
//! # Trust Model
//!
//! The PQ public key is fetched from the server and verified using an
//! Ed25519 signature from a trusted key (the same key Nix already trusts
//! for narinfo signatures). This bootstraps PQ trust from existing Ed25519
//! trust.
//!
//! # Signature Format
//!
//! PQ signatures are transported in narinfo files as an additional header:
//!
//! ```text
//! PQSig: <key-name>:<base64-encoded-ml-dsa-signature>
//! ```
//!
//! The signature is computed over the same fingerprint Nix uses:
//!
//! ```text
//! 1;<store-path>;<nar-hash>;<nar-size>;<comma-separated-refs>
//! ```

mod error;
mod ffi;
pub mod fingerprint;
mod keys;
pub mod plugin;
mod verify;

pub use error::PqSigError;
pub use fingerprint::{compute_fingerprint, fingerprint_from_narinfo, NarinfoFields};
pub use keys::{PqAlgorithm, PqPublicKey, PqSecretKey, SignedPqPublicKey};
pub use plugin::{init_pq_verification, verify_narinfo_pq};
pub use verify::{extract_pqsig_header, parse_pqsig_header, verify_narinfo, PqSigHeader};

/// Re-export fips204 modules for users who need direct access.
/// See [`PqAlgorithm`] for the supported security levels:
/// - Dilithium2 (ML-DSA-44): ~128-bit security, smallest signatures
/// - Dilithium3 (ML-DSA-65): ~192-bit security (default, recommended)
/// - Dilithium5 (ML-DSA-87): ~256-bit security, largest signatures
pub mod fips204 {
    pub use ::fips204::{ml_dsa_44, ml_dsa_65, ml_dsa_87, traits};
}
pub use fips204::{ml_dsa_44, ml_dsa_65, ml_dsa_87};

#[cfg(test)]
mod tests;
