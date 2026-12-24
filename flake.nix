{
  description = "PureOS — minimal functional, capability-based OS with a formally verified core";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  };

  outputs =
    {
      self,
      nixpkgs,
    }:
    let
      system = "x86_64-linux";
      pkgs = nixpkgs.legacyPackages.${system};
      stateBtrfs = pkgs.rustPlatform.buildRustPackage {
        pname = "state-btrfs";
        version = "0.1.0";
        src = ./crates/state-btrfs;
        cargoLock.lockFile = ./crates/state-btrfs/Cargo.lock;
      };
    in
    {
      packages.${system}.state-btrfs = stateBtrfs;

      devShells.${system}.default = pkgs.mkShell {
        packages = with pkgs; [
          nixfmt-tree
          deadnix
          statix
          lean4
          btrfs-progs
          rustc
          cargo
          clippy
          rustfmt
        ];
      };

      formatter.${system} = pkgs.nixfmt-tree;

      checks.${system} = {
        formatting = pkgs.runCommand "formatting" { nativeBuildInputs = [ pkgs.nixfmt-tree ]; } ''
          treefmt --ci --walk=filesystem --tree-root=${self}
          touch $out
        '';

        deadnix = pkgs.runCommand "deadnix" { nativeBuildInputs = [ pkgs.deadnix ]; } ''
          deadnix --fail ${self}
          touch $out
        '';

        statix = pkgs.runCommand "statix" { nativeBuildInputs = [ pkgs.statix ]; } ''
          statix check ${self}
          touch $out
        '';

        # Provisional Stage 0 formal-checker smoke test (pending ADR-0003 sign-off).
        hello-proof = pkgs.runCommand "hello-proof" { nativeBuildInputs = [ pkgs.lean4 ]; } ''
          lean -DwarningAsError=true ${self}/proofs/GatekeeperSmoke.lean
          touch $out
        '';

        state-btrfs-rust = stateBtrfs.overrideAttrs (old: {
          pname = "state-btrfs-rust-check";
          nativeBuildInputs = (old.nativeBuildInputs or [ ]) ++ [
            pkgs.clippy
            pkgs.rustfmt
          ];
          dontBuild = true;
          doCheck = true;
          checkPhase = ''
            runHook preCheck
            cargo fmt --check
            cargo clippy --offline --all-targets -- -D warnings
            cargo test --offline
            runHook postCheck
          '';
          installPhase = ''
            touch $out
          '';
        });
      };
    };
}
