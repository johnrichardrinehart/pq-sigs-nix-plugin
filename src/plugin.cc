// PQ signature verification plugin for Nix.
//
// This plugin provides post-quantum signature verification for narinfo files.
// It uses ML-DSA-65 (FIPS-204) signatures transported in the PQSig: header.
//
// Supported Nix versions: 2.30, 2.31, 2.32
//
// Version guards are set by build.rs:
// - NIX_MINOR_VERSION: minor version number for API differences
//   - 2.30: C++20, original plugin API
//   - 2.31: C++23 required (std::views::zip in headers)
//   - 2.32: Requires nix_plugin_entry() symbol (defined in Rust)
//
// Configuration:
// - NEOCACHE_PQ_PUBKEY: Path to PQ public key file
// - NEOCACHE_PQ_STRICT: If "1", reject narinfo without PQSig header

#ifndef NIX_MINOR_VERSION
#define NIX_MINOR_VERSION 31
#endif

#include <iostream>
#include <sstream>

namespace pq_sig {

void announce_plugin_loaded() {
    std::ostringstream msg;
    msg << "pq-sig: ML-DSA-65 signature verification plugin loaded";
    msg << " (built for Nix 2." << NIX_MINOR_VERSION << ")";
    std::cerr << msg.str() << std::endl;
}

} // namespace pq_sig

// Note: nix_plugin_entry() for Nix 2.32+ is defined in ffi.rs.
// It cannot be defined in C++ because Cargo's cdylib version script
// uses `local: *;` which hides all non-Rust symbols.
