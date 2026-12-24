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

      gatekeeperPkg = pkgs.rustPlatform.buildRustPackage {
        pname = "pureos-gatekeeper";
        version = "0.1.0";
        src = ./crates/gatekeeper;
        cargoLock.lockFile = ./crates/gatekeeper/Cargo.lock;
      };

      gatekeeperProof = pkgs.runCommand "gatekeeper-proof" { nativeBuildInputs = [ pkgs.lean4 ]; } ''
        mkdir -p $out
        lean -DwarningAsError=true --root=${self}/proofs -o $out/Gatekeeper.olean ${self}/proofs/Gatekeeper.lean
        LEAN_PATH=$out lean -DwarningAsError=true ${self}/proofs/CheckFixture.lean
      '';
    in
    {
      packages.${system} = {
        gatekeeper = gatekeeperPkg;
      };

      devShells.${system}.default = pkgs.mkShell {
        packages = with pkgs; [
          nixfmt-tree
          deadnix
          statix
          lean4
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

        gatekeeper-proof = gatekeeperProof;

        gatekeeper-rust = gatekeeperPkg.overrideAttrs (old: {
          pname = "pureos-gatekeeper-checks";
          nativeBuildInputs = (old.nativeBuildInputs or [ ]) ++ [
            pkgs.clippy
            pkgs.rustfmt
          ];
          checkPhase = ''
            runHook preCheck
            cargo fmt --check
            cargo clippy --offline --all-targets -- -D warnings
            cargo test --offline
            runHook postCheck
          '';
        });

        gatekeeper-diff =
          pkgs.runCommand "gatekeeper-diff"
            {
              nativeBuildInputs = [
                gatekeeperPkg
                pkgs.lean4
              ];
            }
            ''
              LEAN_PATH=${gatekeeperProof} \
                pureos-gatekeeper diff-check ${self}/tests/fixtures/gatekeeper ${self}/proofs/CheckFixture.lean
              touch $out
            '';
      };
    };
}
