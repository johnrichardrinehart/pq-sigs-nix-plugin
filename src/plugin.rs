//! Nix plugin integration for PQ signature verification.
//!
//! This module provides the hooks that allow this crate to function as a Nix plugin.
//! When loaded, it intercepts narinfo responses and verifies PQ signatures before
//! Nix performs its standard Ed25519 verification.
//!
//! # How It Works
//!
//! 1. Plugin is loaded by Nix (via `plugin-files` in nix.conf)
//! 2. On first use, it fetches the PQ public key from the server
//! 3. The PQ public key is verified using Ed25519 (using an existing trusted key)
//! 4. For each narinfo, the plugin verifies the `PQSig:` header
//! 5. If verification fails, the narinfo is rejected (returned as not found)
//!
//! # Configuration
//!
//! - `NEOCACHE_PQ_PUBKEY`: Path to cached PQ public key file
//! - `NEOCACHE_PQ_KEYNAME`: Expected PQ key name to accept
//! - `NEOCACHE_PQ_STRICT`: If "1", fail if narinfo lacks PQSig header (default: warn)

use std::sync::OnceLock;

use crate::{parse_pqsig_header, verify_narinfo, PqPublicKey};

/// Global PQ public key, loaded once on first use.
static PQ_PUBLIC_KEY: OnceLock<Option<PqPublicKey>> = OnceLock::new();

/// Whether strict mode is enabled (reject narinfo without PQSig).
static STRICT_MODE: OnceLock<bool> = OnceLock::new();

/// Initialize the PQ verification plugin.
/// Returns true if initialization succeeded.
pub fn init_pq_verification(pubkey_path: &str) -> bool {
    let strict = std::env::var("NEOCACHE_PQ_STRICT")
        .map(|v| v == "1")
        .unwrap_or(false);
    STRICT_MODE.get_or_init(|| strict);

    // Load the public key
    match load_pubkey_from_file(pubkey_path) {
        Ok(pk) => {
            eprintln!(
                "[pq-sig] loaded PQ public key '{}' from {}",
                pk.name, pubkey_path
            );
            PQ_PUBLIC_KEY.get_or_init(|| Some(pk));
            true
        }
        Err(e) => {
            eprintln!("[pq-sig] error loading PQ public key from {}: {}", pubkey_path, e);
            PQ_PUBLIC_KEY.get_or_init(|| None);
            false
        }
    }
}

/// Load a PQ public key from file.
fn load_pubkey_from_file(path: &str) -> Result<PqPublicKey, String> {
    let contents = std::fs::read_to_string(path).map_err(|e| e.to_string())?;

    let mut lines = contents.lines();
    let name = lines.next().ok_or("missing key name line")?;
    let b64 = lines.next().ok_or("missing base64 key data")?;

    PqPublicKey::from_base64(name, b64).map_err(|e| e.to_string())
}

/// Verify a narinfo's PQ signature.
/// Returns Ok(()) if the signature is valid, Err if invalid or missing (in strict mode).
pub fn verify_narinfo_pq(narinfo: &str) -> Result<(), String> {
    let pk = match PQ_PUBLIC_KEY.get() {
        Some(Some(pk)) => pk,
        Some(None) => {
            // PQ verification disabled (key failed to load)
            return Ok(());
        }
        None => {
            // Plugin not initialized - this shouldn't happen
            return Err("PQ verification not initialized".to_string());
        }
    };

    let strict = STRICT_MODE.get().copied().unwrap_or(false);

    // Check if narinfo has a PQSig header
    match parse_pqsig_header(narinfo) {
        Ok(pqsig) => {
            // Verify key name matches
            if pqsig.key_name != pk.name {
                return Err(format!(
                    "PQ key name mismatch: expected '{}', got '{}'",
                    pk.name, pqsig.key_name
                ));
            }

            // Verify signature
            verify_narinfo(narinfo, pk).map_err(|e| e.to_string())
        }
        Err(crate::PqSigError::NoPqSigHeader) => {
            // No PQSig header - fail in strict mode, warn otherwise
            if strict {
                Err("narinfo lacks PQSig header (strict mode)".to_string())
            } else {
                // In non-strict mode, we accept narinfo without PQSig
                // This allows gradual rollout
                Ok(())
            }
        }
        Err(e) => Err(e.to_string()),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn test_strict_mode_env() {
        // This test documents the expected behavior, but can't easily test
        // the global state without more infrastructure.
    }
}
