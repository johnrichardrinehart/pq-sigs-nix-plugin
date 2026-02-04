//! Integration tests demonstrating PQ signature verification.
//!
//! These tests show what a complete narinfo with PQ signature looks like.

use crate::fingerprint::{compute_fingerprint, NarinfoFields};
use crate::keys::PqSecretKey;
use crate::verify::{extract_pqsig_header, verify_narinfo};

/// Example of what a narinfo with PQ signature looks like.
#[test]
fn test_complete_narinfo_signature_flow() {
    // 1. Server generates a PQ keypair (done once, stored securely)
    let (secret_key, public_key) = PqSecretKey::generate("cache.example.org-pq-1");

    // 2. Server has a store path to sign
    let fields = NarinfoFields {
        store_path: "/nix/store/w9yy7v61ipb5rx6i9n2rvnaq56whr6g8-hello-2.12.1".to_string(),
        nar_hash: "sha256:1lmwjicvbzdmv9b1c3rplc8rynwfz7vi1hamn899m72qpjk46fhn".to_string(),
        nar_size: 226552,
        references: vec![
            "3n58xw4373jp0ljirf06d8077j15pc4j-glibc-2.37-8".to_string(),
            "w9yy7v61ipb5rx6i9n2rvnaq56whr6g8-hello-2.12.1".to_string(),
        ],
    };

    // 3. Server computes fingerprint (same as Nix does)
    let fingerprint = compute_fingerprint(&fields).unwrap();
    assert_eq!(
        fingerprint,
        "1;/nix/store/w9yy7v61ipb5rx6i9n2rvnaq56whr6g8-hello-2.12.1;\
         sha256:1lmwjicvbzdmv9b1c3rplc8rynwfz7vi1hamn899m72qpjk46fhn;\
         226552;\
         /nix/store/3n58xw4373jp0ljirf06d8077j15pc4j-glibc-2.37-8,/nix/store/w9yy7v61ipb5rx6i9n2rvnaq56whr6g8-hello-2.12.1"
    );

    // 4. Server signs the fingerprint with PQ key
    let pq_signature = secret_key.sign_nix_format(fingerprint.as_bytes());

    // 5. Server constructs the complete narinfo
    let narinfo = format!(
        r#"StorePath: /nix/store/w9yy7v61ipb5rx6i9n2rvnaq56whr6g8-hello-2.12.1
URL: nar/1lmwjicvbzdmv9b1c3rplc8rynwfz7vi1hamn899m72qpjk46fhn.nar.zst
Compression: zstd
FileHash: sha256:0i5biw0g01514llhfg6v1nlq11bvx9j9qmhchcy7wx2ravnmkqp2
FileSize: 63288
NarHash: sha256:1lmwjicvbzdmv9b1c3rplc8rynwfz7vi1hamn899m72qpjk46fhn
NarSize: 226552
References: 3n58xw4373jp0ljirf06d8077j15pc4j-glibc-2.37-8 w9yy7v61ipb5rx6i9n2rvnaq56whr6g8-hello-2.12.1
Deriver: 35n1i55vl9mxwskfvws2qwl3vglj0rl8-hello-2.12.1.drv
Sig: cache.example.org-1:Ed25519SignatureHereBase64==
PQSig: {}
"#,
        pq_signature
    );

    println!("=== Complete narinfo with PQ signature ===\n{}", narinfo);
    println!("=== PQ Signature length: {} chars ===", pq_signature.len());

    // 6. Client extracts and verifies the PQ signature
    let result = verify_narinfo(&narinfo, &public_key);
    assert!(result.is_ok(), "PQ signature verification should succeed");
}

/// Demonstrate what the PQ signature header looks like.
#[test]
fn test_pqsig_header_format() {
    let (secret_key, _public_key) = PqSecretKey::generate("my-cache-pq-1");

    let message = b"test message";
    let sig = secret_key.sign_nix_format(message);

    println!("=== PQSig header format ===");
    println!("PQSig: {}", sig);
    println!("Total length: {} bytes", sig.len());

    // Parse it back
    let parsed = extract_pqsig_header(&format!("PQSig: {}", sig))
        .expect("should parse");

    assert_eq!(parsed.key_name, "my-cache-pq-1");
    // Base64 of 3309 bytes ≈ 4412 chars
    assert!(parsed.signature_b64.len() > 4000);
}

/// Verify that tampered narinfo fails verification.
#[test]
fn test_tampered_narinfo_fails() {
    let (secret_key, public_key) = PqSecretKey::generate("cache.example.org-pq-1");

    let original_narinfo = r#"StorePath: /nix/store/abc123-hello-2.12
URL: nar/abc123.nar.zst
Compression: zstd
FileHash: sha256:deadbeef
FileSize: 5000
NarHash: sha256:1b2c3d4e5f
NarSize: 12345
References: def456-glibc-2.38
"#;

    // Sign the original
    let fingerprint = crate::fingerprint::fingerprint_from_narinfo(original_narinfo).unwrap();
    let pq_sig = secret_key.sign_nix_format(fingerprint.as_bytes());

    let signed_narinfo = format!("{}PQSig: {}\n", original_narinfo, pq_sig);

    // Verification should pass
    assert!(verify_narinfo(&signed_narinfo, &public_key).is_ok());

    // Tamper with the NarSize
    let tampered_narinfo = signed_narinfo.replace("NarSize: 12345", "NarSize: 99999");

    // Verification should fail
    let result = verify_narinfo(&tampered_narinfo, &public_key);
    assert!(result.is_err(), "Tampered narinfo should fail verification");
}

/// Verify wrong key fails.
#[test]
fn test_wrong_key_fails() {
    let (secret_key, _) = PqSecretKey::generate("cache.example.org-pq-1");
    let (_, wrong_public_key) = PqSecretKey::generate("other-cache-pq-1");

    let narinfo = r#"StorePath: /nix/store/abc123-hello-2.12
URL: nar/abc123.nar.zst
Compression: zstd
FileHash: sha256:deadbeef
FileSize: 5000
NarHash: sha256:1b2c3d4e5f
NarSize: 12345
References: def456-glibc-2.38
"#;

    let fingerprint = crate::fingerprint::fingerprint_from_narinfo(narinfo).unwrap();
    let pq_sig = secret_key.sign_nix_format(fingerprint.as_bytes());
    let signed_narinfo = format!("{}PQSig: {}\n", narinfo, pq_sig);

    // Verification with wrong key should fail
    let result = verify_narinfo(&signed_narinfo, &wrong_public_key);
    assert!(result.is_err(), "Wrong key should fail verification");
}

/// Show key sizes.
#[test]
fn test_key_sizes() {
    let (_, public_key) = PqSecretKey::generate("test-pq-1");

    let pk_b64 = public_key.to_base64();
    let pk_nix = public_key.to_nix_format();

    println!("=== Dilithium3 (ML-DSA-65) Key Sizes ===");
    println!("Public key (base64): {} chars", pk_b64.len());
    println!("Public key (nix format): {} chars", pk_nix.len());
    println!(
        "Public key (raw): {} bytes",
        public_key.algorithm.public_key_size()
    );
    println!(
        "Signature (raw): {} bytes",
        public_key.algorithm.signature_size()
    );

    // Base64 overhead is ~33%
    // 1952 bytes * 4/3 ≈ 2603 chars for public key
    // 3309 bytes * 4/3 ≈ 4412 chars for signature
    assert!(pk_b64.len() > 2500 && pk_b64.len() < 2700);
}
