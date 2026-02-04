//! CXX bridge for the Nix plugin.
//!
//! This module defines the FFI boundary between Rust and C++.

use crate::plugin::{init_pq_verification, verify_narinfo_pq};

#[cxx::bridge(namespace = "pq_sig")]
mod ffi {
    /// Result of PQ signature verification.
    struct VerifyResult {
        /// Whether verification succeeded.
        valid: bool,
        /// Error message if verification failed.
        error: String,
    }

    extern "Rust" {
        /// Initialize the PQ verification plugin with the path to the public key file.
        /// Returns true if initialization succeeded.
        fn init_plugin(pubkey_path: &str) -> bool;

        /// Verify a narinfo's PQ signature.
        /// Returns a VerifyResult indicating success or failure.
        fn verify_narinfo(narinfo: &str) -> VerifyResult;
    }

    #[cfg(feature = "pq_sig_plugin")]
    unsafe extern "C++" {
        include!("pq-sig/src/plugin.h");

        /// Called when plugin is first loaded to print registration message.
        #[allow(dead_code)] // Called from Rust side
        fn announce_plugin_loaded();
    }
}

fn init_plugin(pubkey_path: &str) -> bool {
    init_pq_verification(pubkey_path)
}

fn verify_narinfo(narinfo: &str) -> ffi::VerifyResult {
    match verify_narinfo_pq(narinfo) {
        Ok(()) => ffi::VerifyResult {
            valid: true,
            error: String::new(),
        },
        Err(e) => ffi::VerifyResult {
            valid: false,
            error: e,
        },
    }
}

// Announce plugin load when the library is loaded.
// This uses the ctor crate to run at library initialization time.
// Works for all Nix versions (2.30, 2.31, 2.32+).
#[cfg(feature = "pq_sig_plugin")]
#[ctor::ctor]
fn on_library_load() {
    ffi::announce_plugin_loaded();
}

// Nix 2.32+ requires a nix_plugin_entry() symbol to be exported.
// This must be defined in Rust because Cargo's cdylib linking uses a version
// script with `local: *;` that hides all C++ symbols.
#[cfg(all(feature = "nix_plugin_entry", feature = "pq_sig_plugin"))]
#[no_mangle]
pub extern "C" fn nix_plugin_entry() {
    // The library init already announced via ctor, but Nix 2.32+ calls this
    // entry point so we need to provide it.
}
