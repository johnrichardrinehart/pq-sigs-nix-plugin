use std::env;

fn main() {
    // Try to find Nix libraries via pkg-config
    // If Nix isn't available, we skip the C++ build (bin-only mode)
    let nix_store = match pkg_config::Config::new()
        .atleast_version("2.30")
        .probe("nix-store")
    {
        Ok(lib) => lib,
        Err(e) => {
            println!("cargo:warning=nix-store not found: {}", e);
            println!("cargo:warning=Building without Nix plugin support (library/bin only)");
            return;
        }
    };

    // Parse Nix version for conditional compilation
    // Version string is like "2.30.0", "2.31.2", or "2.32.4"
    let nix_version = &nix_store.version;
    let version_parts: Vec<u32> = nix_version
        .split('.')
        .filter_map(|s| s.parse().ok())
        .collect();

    let (_major, minor) = if version_parts.len() >= 2 {
        (version_parts[0], version_parts[1])
    } else {
        (2, 31) // Default to 2.31 if parsing fails
    };

    println!(
        "cargo:warning=Building pq-sig plugin for Nix {}",
        nix_version
    );

    // Validate supported version range
    if minor < 30 {
        println!("cargo:warning=Nix {} is older than 2.30, plugin may not work correctly", nix_version);
    }
    if minor > 32 {
        println!("cargo:warning=Nix {} is newer than 2.32, plugin may need updates", nix_version);
    }

    // Nix 2.32+ requires nix_plugin_entry() function to be exported.
    // We must set this BEFORE cxx_build::bridge() so CXX sees the feature.
    // The cargo:rustc-cfg is for rustc, but we also need to set the env var
    // so CXX can evaluate #[cfg(feature = "nix_plugin_entry")] in ffi.rs.
    if minor >= 32 {
        println!("cargo:rustc-cfg=feature=\"nix_plugin_entry\"");
        // Set env var so cxx_build can see the feature when parsing ffi.rs
        env::set_var("CARGO_FEATURE_NIX_PLUGIN_ENTRY", "1");
    }

    // Build the cxx bridge and C++ glue
    let mut build = cxx_build::bridge("src/ffi.rs");

    // C++ standard selection:
    // - Nix 2.30: C++20 is sufficient
    // - Nix 2.31+: Requires C++23 for std::views::zip in headers
    let cpp_std = if minor >= 31 { "-std=c++23" } else { "-std=c++20" };

    build
        .file("src/plugin.cc")
        .flag_if_supported(cpp_std)
        .flag_if_supported("-Wno-unused-parameter")
        .flag_if_supported("-Wno-missing-field-initializers");

    // Pass version info to C++ for conditional compilation
    let minor_str = format!("{}", minor);
    build.define("NIX_MINOR_VERSION", Some(minor_str.as_str()));

    // Add Nix include paths
    for path in &nix_store.include_paths {
        build.include(path);
    }

    // Add the cxx-generated header directory
    let out_dir = env::var("OUT_DIR").unwrap();
    build.include(&out_dir);

    // Copy plugin.h to OUT_DIR so cxx can find it via the include path.
    // We create a directory structure that matches the include path.
    let manifest_dir = env::var("CARGO_MANIFEST_DIR").unwrap();
    let src_header = std::path::Path::new(&manifest_dir).join("src/plugin.h");
    let dst_dir = std::path::Path::new(&out_dir).join("pq-sig/src");
    std::fs::create_dir_all(&dst_dir).expect("Failed to create include directory");
    std::fs::copy(&src_header, dst_dir.join("plugin.h"))
        .expect("Failed to copy plugin.h to OUT_DIR");

    build.compile("pq_sig_plugin");

    println!("cargo:rerun-if-changed=src/ffi.rs");
    println!("cargo:rerun-if-changed=src/plugin.cc");
    println!("cargo:rerun-if-changed=src/plugin.h");
}
