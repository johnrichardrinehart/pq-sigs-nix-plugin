//! Fingerprint computation matching Nix's format.
//!
//! Nix computes a fingerprint for signing as:
//! ```text
//! 1;<store-path>;<nar-hash>;<nar-size>;<comma-separated-refs>
//! ```
//!
//! Important: The fingerprint uses:
//! - Base32 (nix32) encoded hash, not hex
//! - Full store paths for references (not basenames)

use crate::error::PqSigError;

/// Parsed narinfo fields needed for fingerprint computation.
#[derive(Debug, Clone)]
pub struct NarinfoFields {
    pub store_path: String,
    pub nar_hash: String,
    pub nar_size: u64,
    pub references: Vec<String>,
}

/// Nix's base32 alphabet (not standard base32!)
const NIX32_ALPHABET: &[u8; 32] = b"0123456789abcdfghijklmnpqrsvwxyz";

/// Convert hex hash to Nix's base32 format.
///
/// Nix uses a custom base32 encoding (nix32) that's different from standard base32.
fn hex_to_nix32(hex: &str) -> Result<String, PqSigError> {
    // Decode hex to bytes
    let bytes = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16))
        .collect::<Result<Vec<u8>, _>>()
        .map_err(|_| PqSigError::InvalidHash)?;

    // Encode using Nix's base32 (processes bits in reverse order)
    let mut result = String::new();
    let len = bytes.len();
    // Nix32 encoding is quirky - it processes the bytes in a specific way
    // For a 32-byte hash, it outputs 52 characters
    for n in (0..=(len * 8 - 1) / 5).rev() {
        let b = n * 5;
        let i = b / 8;
        let j = b % 8;
        let mut c = (bytes[i] >> j) as u16;
        if i + 1 < len {
            c |= (bytes[i + 1] as u16) << (8 - j);
        }
        result.push(NIX32_ALPHABET[(c & 0x1f) as usize] as char);
    }
    Ok(result)
}

impl NarinfoFields {
    /// Parse narinfo fields from a narinfo string.
    ///
    /// Handles both `Key: Value` and `Key:Value` formats.
    pub fn parse(narinfo: &str) -> Result<Self, PqSigError> {
        let mut store_path = None;
        let mut nar_hash = None;
        let mut nar_size = None;
        let mut references = Vec::new();

        for line in narinfo.lines() {
            // Split on first colon, then trim whitespace from value
            if let Some((key, value)) = line.split_once(':') {
                let value = value.trim();
                match key {
                    "StorePath" => store_path = Some(value.to_string()),
                    "NarHash" => nar_hash = Some(value.to_string()),
                    "NarSize" => {
                        nar_size = value.parse().ok();
                    }
                    "References" => {
                        if !value.is_empty() {
                            references = value.split_whitespace().map(String::from).collect();
                        }
                    }
                    _ => {}
                }
            }
        }

        Ok(Self {
            store_path: store_path.ok_or(PqSigError::MissingNarinfoField("StorePath"))?,
            nar_hash: nar_hash.ok_or(PqSigError::MissingNarinfoField("NarHash"))?,
            nar_size: nar_size.ok_or(PqSigError::MissingNarinfoField("NarSize"))?,
            references,
        })
    }

    /// Get the store directory from the store path.
    fn store_dir(&self) -> &str {
        // store_path is like /nix/store/xxx-name, store_dir is /nix/store
        self.store_path
            .rfind('/')
            .map(|i| &self.store_path[..i])
            .unwrap_or("/nix/store")
    }

    /// Convert hash to Nix's base32 format for fingerprint.
    ///
    /// Narinfo may contain hex or base32 hash; fingerprint always uses base32.
    fn hash_for_fingerprint(&self) -> Result<String, PqSigError> {
        // Parse "sha256:..." format
        let (algo, hash_data) = self
            .nar_hash
            .split_once(':')
            .ok_or(PqSigError::InvalidHash)?;

        // Check if already base32 (contains only nix32 chars and is 52 chars for sha256)
        let is_base32 = hash_data.len() == 52
            && hash_data
                .chars()
                .all(|c| NIX32_ALPHABET.contains(&(c as u8)));

        if is_base32 {
            // Already in base32 format
            Ok(self.nar_hash.clone())
        } else {
            // Assume hex, convert to base32
            let base32 = hex_to_nix32(hash_data)?;
            Ok(format!("{}:{}", algo, base32))
        }
    }
}

/// Compute the fingerprint for a narinfo, matching Nix's format.
///
/// Format: `1;<store-path>;<nar-hash-base32>;<nar-size>;<comma-separated-full-refs>`
///
/// Important: The fingerprint uses:
/// - Base32 (nix32) encoded hash
/// - Full store paths for references (not basenames)
pub fn compute_fingerprint(fields: &NarinfoFields) -> Result<String, PqSigError> {
    let store_dir = fields.store_dir();

    // Convert hash to base32 if needed
    let hash = fields.hash_for_fingerprint()?;

    // Build references as full paths
    let refs: Vec<String> = fields
        .references
        .iter()
        .map(|r| {
            if r.starts_with('/') {
                // Already a full path
                r.clone()
            } else {
                // Basename, convert to full path
                format!("{}/{}", store_dir, r)
            }
        })
        .collect();

    Ok(format!(
        "1;{};{};{};{}",
        fields.store_path,
        hash,
        fields.nar_size,
        refs.join(",")
    ))
}

/// Compute fingerprint directly from a narinfo string.
pub fn fingerprint_from_narinfo(narinfo: &str) -> Result<String, PqSigError> {
    let fields = NarinfoFields::parse(narinfo)?;
    compute_fingerprint(&fields)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_fingerprint_computation_base32() {
        // Use a base32 hash (already in nix32 format)
        let fields = NarinfoFields {
            store_path: "/nix/store/abc123-hello-2.12".to_string(),
            nar_hash: "sha256:1lmwjicvbzdmv9b1c3rplc8rynwfz7vi1hamn899m72qpjk46fhn".to_string(),
            nar_size: 12345,
            references: vec!["def456-glibc-2.38".to_string(), "ghi789-gcc-13".to_string()],
        };

        let fp = compute_fingerprint(&fields).unwrap();
        assert_eq!(
            fp,
            "1;/nix/store/abc123-hello-2.12;sha256:1lmwjicvbzdmv9b1c3rplc8rynwfz7vi1hamn899m72qpjk46fhn;12345;/nix/store/def456-glibc-2.38,/nix/store/ghi789-gcc-13"
        );
    }

    #[test]
    fn test_fingerprint_no_refs() {
        let fields = NarinfoFields {
            store_path: "/nix/store/abc123-hello-2.12".to_string(),
            nar_hash: "sha256:1lmwjicvbzdmv9b1c3rplc8rynwfz7vi1hamn899m72qpjk46fhn".to_string(),
            nar_size: 12345,
            references: vec![],
        };

        let fp = compute_fingerprint(&fields).unwrap();
        assert_eq!(fp, "1;/nix/store/abc123-hello-2.12;sha256:1lmwjicvbzdmv9b1c3rplc8rynwfz7vi1hamn899m72qpjk46fhn;12345;");
    }

    #[test]
    fn test_parse_narinfo() {
        let narinfo = r#"StorePath: /nix/store/abc123-hello-2.12
URL: nar/abc123.nar.zst
Compression: zstd
FileHash: sha256:deadbeef
FileSize: 5000
NarHash: sha256:1b2c3d4e5f
NarSize: 12345
References: def456-glibc-2.38 ghi789-gcc-13
Sig: cache.example.org-1:base64sig
"#;

        let fields = NarinfoFields::parse(narinfo).unwrap();
        assert_eq!(fields.store_path, "/nix/store/abc123-hello-2.12");
        assert_eq!(fields.nar_hash, "sha256:1b2c3d4e5f");
        assert_eq!(fields.nar_size, 12345);
        assert_eq!(fields.references.len(), 2);
    }
}
