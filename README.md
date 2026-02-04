# pq-sig-nix

Post-quantum signature verification for Nix binary caches using ML-DSA (FIPS-204).

This project provides:
- A **Nix plugin** that verifies post-quantum signatures on narinfo files
- A **CLI tool** for key generation, signing, and verification

## Installation

### CLI Tool Only

Build the standalone CLI (no Nix dependencies required):

```sh
nix build .#pq-sig-nix
```

Output: `$out/bin/pq-sig-nix`

### Plugin + CLI

Build the plugin for your Nix version:

```sh
# For Nix 2.32 (default)
nix build .#pq-sig-nix-plugin-2_32

# For other versions
nix build .#pq-sig-nix-plugin-2_30
nix build .#pq-sig-nix-plugin-2_31
```

Outputs:
- `$out/lib/nix/plugins/libpq_sig.so` (plugin)
- `$out/bin/pq-sig-nix` (CLI)

## Plugin Configuration

Add the plugin to your `nix.conf`:

```
plugin-files = /path/to/libpq_sig.so
```

### Environment Variables

| Variable | Description |
|----------|-------------|
| `NEOCACHE_PQ_PUBKEY` | Path to cached PQ public key file |
| `NEOCACHE_PQ_KEYNAME` | Expected PQ key name to accept |
| `NEOCACHE_PQ_STRICT` | If `1`, fail if narinfo lacks `PQSig:` header (default: warn only) |

## CLI Tool Usage

### Generate a Keypair

```sh
# Default algorithm (Dilithium3/ML-DSA-65)
pq-sig-nix keygen --name cache.example.org-pq-1 cache.key
# Creates: cache.key (secret) and cache.key.pub (public)

# Specify algorithm
pq-sig-nix keygen --name cache.example.org-pq-1 --algorithm dilithium5 cache.key
```

### Sign a Narinfo File

```sh
# File mode: creates hello.narinfo.signed
pq-sig-nix sign --key cache.key hello.narinfo

# Stdin/stdout mode: outputs PQSig line
pq-sig-nix sign --key cache.key < hello.narinfo
```

### Verify a Signature

```sh
# File mode
pq-sig-nix verify --key cache.key.pub hello.narinfo.signed

# Stdin mode
pq-sig-nix verify --key cache.key.pub < hello.narinfo.signed
```

### Display Public Key

```sh
pq-sig-nix show-pubkey --key cache.key.pub
```

### Generate Shell Completions

```sh
# Bash
pq-sig-nix completions bash > ~/.local/share/bash-completion/completions/pq-sig-nix

# Zsh
pq-sig-nix completions zsh > ~/.zfunc/_pq-sig-nix

# Fish
pq-sig-nix completions fish > ~/.config/fish/completions/pq-sig-nix.fish
```

## Supported Algorithms

| Algorithm | NIST Name | Security Level | Key Size | Signature Size |
|-----------|-----------|----------------|----------|----------------|
| `dilithium2` | ML-DSA-44 | ~128-bit | 1312 bytes (public) | 2420 bytes |
| `dilithium3` | ML-DSA-65 | ~192-bit (default) | 1952 bytes (public) | 3309 bytes |
| `dilithium5` | ML-DSA-87 | ~256-bit | 2592 bytes (public) | 4627 bytes |

Dilithium3 is recommended for most use cases, balancing security and performance.

## Limitations

### Client-Side Opt-In Only

This plugin only adds PQ verification on clients that have it installed and configured. Clients without the plugin will silently fall back to standard Ed25519 verification only. This means you cannot enforce PQ signature verification across your organization unless you control the Nix configuration for all developers, CI systems, and automation. If mandatory PQ verification is a requirement, you must ensure the plugin is deployed and configured everywhere Nix is used.

### ABI Compatibility

The plugin must be built against the exact Nix version you're using. Mismatched versions may crash or fail to load. Check your Nix version with `nix --version` and use the matching plugin package.

### Limited Version Coverage

Plugins are only provided for Nix 2.30, 2.31, and 2.32. If you use a different version, you'll need to build your own by adding the appropriate Nix input to `flake.nix`.

### Non-Strict Mode by Default

By default, the plugin does NOT fail when a narinfo is missing the `PQSig:` header - it only warns. The plugin fails only when a `PQSig:` header is present but invalid.

To reject unsigned narinfos:
```sh
export NEOCACHE_PQ_STRICT=1
```

### Gradual Rollout Design

The permissive default allows mixing PQ-signed and unsigned content during transition periods. This is intentional - you can enable PQ verification without breaking access to caches that haven't adopted PQ signatures yet.

## Development

Enter the development shell:

```sh
nix develop
```

This provides: `cargo`, `rustc`, `rustfmt`, `clippy`, `rust-analyzer`
