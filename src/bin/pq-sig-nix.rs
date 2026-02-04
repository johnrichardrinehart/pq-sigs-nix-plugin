//! CLI tool for post-quantum signature key management and verification.
//!
//! Uses Dilithium (ML-DSA), a post-quantum signature scheme standardized
//! by NIST as FIPS-204. Supports all three security levels:
//! - Dilithium2 (ML-DSA-44): ~128-bit security
//! - Dilithium3 (ML-DSA-65): ~192-bit security (default)
//! - Dilithium5 (ML-DSA-87): ~256-bit security
//!
//! # Examples
//!
//! Generate a new keypair (default Dilithium3):
//! ```sh
//! pq-sig-nix keygen --name cache.example.org-pq-1 cache.key
//! # Creates: cache.key (secret) and cache.key.pub (public)
//! ```
//!
//! Generate a Dilithium5 keypair for higher security:
//! ```sh
//! pq-sig-nix keygen --name cache.example.org-pq-1 --algorithm dilithium5 cache.key
//! ```
//!
//! Sign a narinfo file:
//! ```sh
//! pq-sig-nix sign --key cache.key hello.narinfo
//! # Creates: hello.narinfo.signed
//! ```
//!
//! Verify a narinfo file:
//! ```sh
//! pq-sig-nix verify --key cache.key.pub hello.narinfo.signed
//! ```

use anyhow::{Context, Result};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use clap::{CommandFactory, Parser, Subcommand, ValueEnum};
use clap_complete::{generate, Shell};
use fips204::ml_dsa_44::PrivateKey as PrivateKey44;
use fips204::ml_dsa_65::PrivateKey as PrivateKey65;
use fips204::ml_dsa_87::PrivateKey as PrivateKey87;
use fips204::traits::SerDes;
use pq_sig::{
    extract_pqsig_header, fingerprint_from_narinfo, PqAlgorithm, PqPublicKey, PqSecretKey,
};
use std::fs;
use std::io::{self, Read, Write};
use std::path::PathBuf;

/// Post-quantum signature tool for Nix binary caches.
///
/// Supports Dilithium2, Dilithium3 (default), and Dilithium5.
#[derive(Parser)]
#[command(name = "pq-sig-nix")]
#[command(author, version, about, long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

/// Algorithm choice for key generation.
#[derive(Clone, Copy, Debug, Default, ValueEnum)]
enum Algorithm {
    /// Dilithium2 (ML-DSA-44): ~128-bit security, smallest keys/signatures
    Dilithium2,
    /// Dilithium3 (ML-DSA-65): ~192-bit security (recommended)
    #[default]
    Dilithium3,
    /// Dilithium5 (ML-DSA-87): ~256-bit security, largest keys/signatures
    Dilithium5,
}

impl From<Algorithm> for PqAlgorithm {
    fn from(alg: Algorithm) -> Self {
        match alg {
            Algorithm::Dilithium2 => PqAlgorithm::Dilithium2,
            Algorithm::Dilithium3 => PqAlgorithm::Dilithium3,
            Algorithm::Dilithium5 => PqAlgorithm::Dilithium5,
        }
    }
}

#[derive(Subcommand)]
enum Commands {
    /// Generate a new Dilithium keypair
    ///
    /// Creates <KEY_FILE> (secret key) and <KEY_FILE>.pub (public key).
    /// Default algorithm is Dilithium3 (~192-bit security).
    Keygen {
        /// Key name embedded in the keypair (e.g., "cache.example.org-pq-1")
        #[arg(short, long)]
        name: String,

        /// Algorithm to use (default: dilithium3)
        #[arg(short, long, value_enum, default_value_t = Algorithm::Dilithium3)]
        algorithm: Algorithm,

        /// Output path for the secret key (public key will be <path>.pub)
        key_file: PathBuf,
    },

    /// Sign a narinfo file
    ///
    /// If FILE is provided: creates <FILE>.signed with original content + PQSig
    /// If FILE is omitted or "-": reads from stdin, outputs PQSig line to stdout
    ///
    /// Examples:
    ///   pq-sig-nix sign -k cache.key hello.narinfo   # creates hello.narinfo.signed
    ///   pq-sig-nix sign -k cache.key < hello.narinfo # outputs PQSig line to stdout
    Sign {
        /// Path to the secret key file
        #[arg(short, long)]
        key: PathBuf,

        /// Path to the narinfo file (omit or use "-" for stdin/stdout mode)
        narinfo: Option<PathBuf>,
    },

    /// Verify a PQ signature on a narinfo file
    ///
    /// If FILE is omitted or "-": reads from stdin
    ///
    /// Examples:
    ///   pq-sig-nix verify -k cache.key.pub hello.narinfo.signed
    ///   pq-sig-nix verify -k cache.key.pub < hello.narinfo.signed
    Verify {
        /// Path to the public key file
        #[arg(short, long)]
        key: PathBuf,

        /// Path to the signed narinfo file (omit or use "-" for stdin)
        narinfo: Option<PathBuf>,
    },

    /// Show public key in Nix format (name:base64)
    ShowPubkey {
        /// Path to the public key file
        #[arg(short, long)]
        key: PathBuf,
    },

    /// Generate shell completions
    ///
    /// Bash:
    ///   pq-sig-nix completions bash > ~/.local/share/bash-completion/completions/pq-sig-nix
    ///   # Then restart your shell or run: source ~/.local/share/bash-completion/completions/pq-sig-nix
    ///
    /// Zsh:
    ///   pq-sig-nix completions zsh > ~/.zfunc/_pq-sig-nix
    ///   # Add to ~/.zshrc if not already present: fpath=(~/.zfunc $fpath); autoload -Uz compinit && compinit
    ///   # Then restart your shell or run: compinit
    ///
    /// Fish:
    ///   pq-sig-nix completions fish > ~/.config/fish/completions/pq-sig-nix.fish
    ///   # Completions are loaded automatically on next shell start
    Completions {
        /// Shell to generate completions for
        shell: Shell,
    },
}

/// Secret key file format:
/// Line 1: key name
/// Line 2: base64-encoded secret key bytes
///
/// The algorithm is auto-detected from key size.
fn read_secret_key(path: &PathBuf) -> Result<PqSecretKey> {
    let contents = fs::read_to_string(path)
        .with_context(|| format!("Failed to read secret key from {:?}", path))?;

    let mut lines = contents.lines();
    let name = lines
        .next()
        .context("Secret key file missing key name line")?;
    let b64 = lines
        .next()
        .context("Secret key file missing base64 key data")?;

    let bytes = BASE64
        .decode(b64)
        .context("Invalid base64 in secret key file")?;

    // Auto-detect algorithm from key size
    let algorithm = PqAlgorithm::from_secret_key_size(bytes.len()).ok_or_else(|| {
        anyhow::anyhow!(
            "Invalid secret key size: {} bytes (expected 2560 for Dilithium2, 4032 for Dilithium3, or 4896 for Dilithium5)",
            bytes.len()
        )
    })?;

    let sk = match algorithm {
        PqAlgorithm::Dilithium2 => {
            let mut arr = [0u8; 2560];
            arr.copy_from_slice(&bytes);
            let key =
                PrivateKey44::try_from_bytes(arr).map_err(|_| anyhow::anyhow!("Invalid Dilithium2 secret key"))?;
            PqSecretKey::from_raw_d2(name.to_string(), key)
        }
        PqAlgorithm::Dilithium3 => {
            let mut arr = [0u8; 4032];
            arr.copy_from_slice(&bytes);
            let key =
                PrivateKey65::try_from_bytes(arr).map_err(|_| anyhow::anyhow!("Invalid Dilithium3 secret key"))?;
            PqSecretKey::from_raw_d3(name.to_string(), key)
        }
        PqAlgorithm::Dilithium5 => {
            let mut arr = [0u8; 4896];
            arr.copy_from_slice(&bytes);
            let key =
                PrivateKey87::try_from_bytes(arr).map_err(|_| anyhow::anyhow!("Invalid Dilithium5 secret key"))?;
            PqSecretKey::from_raw_d5(name.to_string(), key)
        }
    };

    Ok(sk)
}

/// Public key file format:
/// Line 1: key name
/// Line 2: base64-encoded public key bytes
///
/// The algorithm is auto-detected from key size.
fn read_public_key(path: &PathBuf) -> Result<PqPublicKey> {
    let contents = fs::read_to_string(path)
        .with_context(|| format!("Failed to read public key from {:?}", path))?;

    let mut lines = contents.lines();
    let name = lines
        .next()
        .context("Public key file missing key name line")?;
    let b64 = lines
        .next()
        .context("Public key file missing base64 key data")?;

    PqPublicKey::from_base64(name, b64).context("Invalid public key")
}

fn write_secret_key(path: &PathBuf, sk: &PqSecretKey, sk_bytes: &[u8]) -> Result<()> {
    let mut file = fs::File::create(path)
        .with_context(|| format!("Failed to create secret key file {:?}", path))?;

    // Set restrictive permissions on Unix
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }

    writeln!(file, "{}", sk.name)?;
    writeln!(file, "{}", BASE64.encode(sk_bytes))?;
    Ok(())
}

fn write_public_key(path: &PathBuf, pk: &PqPublicKey) -> Result<()> {
    let mut file = fs::File::create(path)
        .with_context(|| format!("Failed to create public key file {:?}", path))?;

    writeln!(file, "{}", pk.name)?;
    writeln!(file, "{}", pk.to_base64())?;
    Ok(())
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Keygen {
            name,
            algorithm,
            key_file,
        } => {
            let alg: PqAlgorithm = algorithm.into();
            eprintln!("Generating {} keypair for '{}'...", alg, name);

            let (sk, pk, sk_bytes) = PqSecretKey::generate_with_bytes_and_algorithm(&name, alg);

            // Write secret key to key_file
            write_secret_key(&key_file, &sk, &sk_bytes)?;

            // Write public key to key_file.pub
            let mut pub_path = key_file.clone().into_os_string();
            pub_path.push(".pub");
            let pub_path = PathBuf::from(pub_path);

            write_public_key(&pub_path, &pk)?;

            eprintln!("Private Key => {}", key_file.display());
            eprintln!("Public Key  => {}", pub_path.display());
        }

        Commands::Sign { key, narinfo } => {
            let sk = read_secret_key(&key)?;

            // Check if we should use stdin/stdout mode
            let use_stdin = narinfo.as_ref().is_none_or(|p| p.as_os_str() == "-");

            if use_stdin {
                // stdin/stdout mode: read from stdin, output just PQSig line
                let mut narinfo_content = String::new();
                io::stdin()
                    .read_to_string(&mut narinfo_content)
                    .context("Failed to read narinfo from stdin")?;

                let fingerprint =
                    fingerprint_from_narinfo(&narinfo_content).context("Failed to parse narinfo")?;
                let sig = sk.sign_nix_format(fingerprint.as_bytes());

                println!("PQSig: {}", sig);
            } else {
                // File mode: read from file, write <file>.signed
                let narinfo_path = narinfo.unwrap();
                let narinfo_content = fs::read_to_string(&narinfo_path)
                    .with_context(|| format!("Failed to read narinfo from {:?}", narinfo_path))?;

                let fingerprint =
                    fingerprint_from_narinfo(&narinfo_content).context("Failed to parse narinfo")?;
                let sig = sk.sign_nix_format(fingerprint.as_bytes());

                // Write original content + PQSig line to <file>.signed
                let mut signed_path = narinfo_path.clone().into_os_string();
                signed_path.push(".signed");
                let signed_path = PathBuf::from(signed_path);

                let mut file = fs::File::create(&signed_path)
                    .with_context(|| format!("Failed to create {:?}", signed_path))?;

                // Write original narinfo content
                write!(file, "{}", narinfo_content)?;
                // Ensure there's a newline before PQSig if needed
                if !narinfo_content.ends_with('\n') {
                    writeln!(file)?;
                }
                // Append PQSig line
                writeln!(file, "PQSig: {}", sig)?;

                eprintln!("Signed => {}", signed_path.display());
            }
        }

        Commands::Verify { key, narinfo } => {
            let pk = read_public_key(&key)?;

            // Check if we should use stdin mode
            let use_stdin = narinfo.as_ref().is_none_or(|p| p.as_os_str() == "-");

            let narinfo_content = if use_stdin {
                let mut content = String::new();
                io::stdin()
                    .read_to_string(&mut content)
                    .context("Failed to read narinfo from stdin")?;
                content
            } else {
                let narinfo_path = narinfo.unwrap();
                fs::read_to_string(&narinfo_path)
                    .with_context(|| format!("Failed to read narinfo from {:?}", narinfo_path))?
            };

            // Parse the PQSig header
            let pqsig = extract_pqsig_header(&narinfo_content)?;

            // Verify key name matches
            if pqsig.key_name != pk.name {
                anyhow::bail!(
                    "Key name mismatch: narinfo signed by '{}', but verifying with '{}'",
                    pqsig.key_name,
                    pk.name
                );
            }

            // Compute fingerprint and verify
            let fingerprint =
                fingerprint_from_narinfo(&narinfo_content).context("Failed to parse narinfo")?;

            pk.verify_base64(fingerprint.as_bytes(), &pqsig.signature_b64)?;

            eprintln!(
                "Signature valid (key: {}, algorithm: {})",
                pqsig.key_name, pk.algorithm
            );
        }

        Commands::ShowPubkey { key } => {
            let pk = read_public_key(&key)?;
            println!("{}", pk.to_nix_format());
        }

        Commands::Completions { shell } => {
            generate(shell, &mut Cli::command(), "pq-sig-nix", &mut io::stdout());
        }
    }

    Ok(())
}
