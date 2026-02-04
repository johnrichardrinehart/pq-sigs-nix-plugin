{
  description = "Post-quantum signature verification plugin for Nix binary caches using ML-DSA (FIPS-204)";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs?ref=master";

    flake-parts = {
      url = "github:hercules-ci/flake-parts";
      inputs.nixpkgs-lib.follows = "nixpkgs";
    };

    crane.url = "github:ipetkov/crane";

    nix_2_30 = {
      url = "github:NixOS/nix?ref=2.30-maintenance";
    };

    nix_2_31 = {
      url = "github:NixOS/nix?ref=2.31-maintenance";
    };

    nix_2_32 = {
      url = "github:NixOS/nix?ref=2.32-maintenance";
    };
  };

  outputs = inputs@{ flake-parts, ... }:
    flake-parts.lib.mkFlake { inherit inputs; } {
      imports = [ ./nix/packages.nix ];
      systems = [ "x86_64-linux" "aarch64-linux" "aarch64-darwin" ];
    };
}
