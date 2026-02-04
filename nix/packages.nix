{ inputs, lib, ... }:

let
  nixVersions = {
    "2_30" = { input = inputs.nix_2_30; };
    "2_31" = { input = inputs.nix_2_31; };
    "2_32" = { input = inputs.nix_2_32; };
  };
in
{
  perSystem = { pkgs, system, self', ... }:
    let
      craneLib = inputs.crane.mkLib pkgs;

      src = lib.cleanSourceWith {
        src = lib.cleanSource ./..;
        filter = path: type:
          let baseName = baseNameOf path;
          in !(builtins.elem baseName [ "flake.nix" "flake.lock" "nix" ".git" ]);
      };

      mkPqSigPlugin = versionKey: versionConfig:
        let
          nixPkg = versionConfig.input.packages.${system}.nix;
        in
        craneLib.buildPackage {
          pname = "pq-sig-nix-plugin-${versionKey}";
          version = "0.1.0";
          inherit src;

          # Don't use shared cargoArtifacts - each nix version has different deps
          # Crane will build deps from scratch for each version

          nativeBuildInputs = with pkgs; [ pkg-config installShellFiles ] ++ [ nixPkg.dev ];
          buildInputs = with pkgs; [ boost libarchive ] ++ [ nixPkg nixPkg.dev ];

          cargoExtraArgs = "--features pq_sig_plugin";

          preBuild = ''
            sed -i 's/crate-type = \["rlib"\]/crate-type = ["rlib", "cdylib"]/' Cargo.toml
          '';

          installPhase = ''
            runHook preInstall
            mkdir -p $out/lib/nix/plugins $out/bin
            find target -name "libpq_sig.so" -exec cp {} $out/lib/nix/plugins/ \; 2>/dev/null || true
            find target -name "libpq_sig.dylib" -exec cp {} $out/lib/nix/plugins/ \; 2>/dev/null || true
            find target -path "*/release/pq-sig-nix" -type f -exec cp {} $out/bin/ \;
            runHook postInstall
          '';

          # Verify the plugin loads correctly
          doInstallCheck = true;
          nativeInstallCheckInputs = [ nixPkg ];
          installCheckPhase = ''
            # Only run check if plugin was actually built (not in deps-only phase)
            if [[ -f $out/lib/nix/plugins/libpq_sig.so ]]; then
              echo "Verifying PQ signature plugin loads correctly..."
              output=$(${lib.getExe nixPkg} --version --option plugin-files $out/lib/nix/plugins/libpq_sig.so 2>&1)
              if echo "$output" | grep -q "pq-sig: ML-DSA-65 signature verification plugin loaded"; then
                echo "Plugin loaded successfully for Nix ${versionKey}"
              else
                echo "ERROR: Plugin failed to load. Output: $output"
                exit 1
              fi
            else
              echo "Skipping plugin check (deps-only build)"
            fi
          '';

          meta = {
            description = "Post-quantum signature verification plugin for Nix ${versionKey}";
            platforms = lib.platforms.linux ++ lib.platforms.darwin;
          };
        };

      plugins = lib.mapAttrs mkPqSigPlugin nixVersions;

      # Standalone CLI package - no Nix dependencies needed
      pqSigCli = craneLib.buildPackage {
        pname = "pq-sig-nix";
        version = "0.1.0";
        inherit src;
        # No Nix dependencies needed - pure Rust build
        nativeBuildInputs = with pkgs; [ ];
        buildInputs = with pkgs; [ ];
        # Build only the binary, not the cdylib
        cargoExtraArgs = "--bin pq-sig-nix";
        meta = {
          description = "Post-quantum signature CLI tool for Nix binary caches";
          platforms = lib.platforms.linux ++ lib.platforms.darwin;
        };
      };
    in
    {
      packages = lib.mapAttrs' (k: v: lib.nameValuePair "pq-sig-nix-plugin-${k}" v) plugins // {
        default = plugins."2_32";
        pq-sig-nix = pqSigCli;
      };

      devShells.default = pkgs.mkShell {
        inputsFrom = [ plugins."2_32" ];
        packages = with pkgs; [ cargo rustc rustfmt clippy rust-analyzer ];
      };
    };
}
