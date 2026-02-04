//! Narinfo PQ signature verification.

use crate::error::PqSigError;
use crate::fingerprint::fingerprint_from_narinfo;
use crate::keys::PqPublicKey;
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};

/// Parsed PQSig header.
#[derive(Debug, Clone)]
pub struct PqSigHeader {
    /// Key name (e.g., "cache.example.org-pq-1")
    pub key_name: String,
    /// Base64-encoded signature
    pub signature_b64: String,
}

/// Parse a PQSig header value from a narinfo.
///
/// Format: `key-name:base64-signature`
pub fn parse_pqsig_header(header_value: &str) -> Result<PqSigHeader, PqSigError> {
    let colon_pos = header_value
        .find(':')
        .ok_or(PqSigError::InvalidHeaderFormat)?;

    if colon_pos == 0 {
        return Err(PqSigError::InvalidHeaderFormat);
    }

    Ok(PqSigHeader {
        key_name: header_value[..colon_pos].to_string(),
        signature_b64: header_value[colon_pos + 1..].to_string(),
    })
}

/// Extract the PQSig header from a narinfo string.
pub fn extract_pqsig_header(narinfo: &str) -> Result<PqSigHeader, PqSigError> {
    for line in narinfo.lines() {
        if let Some(value) = line.strip_prefix("PQSig: ") {
            return parse_pqsig_header(value);
        }
    }
    Err(PqSigError::NoPqSigHeader)
}

/// Verify a narinfo's PQ signature.
///
/// Returns `Ok(())` if the signature is valid, or an error otherwise.
pub fn verify_narinfo(narinfo: &str, pq_public_key: &PqPublicKey) -> Result<(), PqSigError> {
    // Extract the PQSig header
    let pqsig = extract_pqsig_header(narinfo)?;

    // Compute the fingerprint (same as Nix does for Ed25519)
    let fingerprint = fingerprint_from_narinfo(narinfo)?;

    // Decode and verify the signature
    let sig_bytes = BASE64.decode(&pqsig.signature_b64)?;
    pq_public_key.verify(fingerprint.as_bytes(), &sig_bytes)?;

    Ok(())
}
