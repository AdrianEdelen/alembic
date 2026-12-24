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

      guestShim = pkgs.rustPlatform.buildRustPackage {
        pname = "pureos-guest-shim";
        version = "0.1.0";
        src = ./crates/guest-shim;
        cargoLock.lockFile = ./crates/guest-shim/Cargo.lock;
      };

      vmm = pkgs.rustPlatform.buildRustPackage {
        pname = "pureos-vmm";
        version = "0.1.0";
        src = ./crates/vmm;
        cargoLock.lockFile = ./crates/vmm/Cargo.lock;
      };

      ffiImages = import ./nix/ffi-image.nix {
        inherit pkgs guestShim;
      };

      ffiNotesSvc = ffiImages.mkFfiImage {
        name = "notes-svc";
        pkg = pkgs.miniserve;
        cmd = [
          "/bin/miniserve"
          "--interfaces"
          "127.0.0.1"
          "--port"
          "8080"
          "/var/lib/app"
        ];
      };

      ffiWorkspaceBusybox = ffiImages.mkFfiImage {
        name = "workspace-busybox";
        pkg = pkgs.busybox;
        cmd = [
          "/bin/busybox"
          "sh"
          "-c"
          "ls -la /var/lib/app"
        ];
      };

      guestInitramfs = ffiImages.mkGuestInitramfs {
        kernel = pkgs.linux;
      };
    in
    {
      packages.${system} = {
        guest-shim = guestShim;
        inherit vmm;
        ffi-notes-svc = ffiNotesSvc;
        ffi-workspace-busybox = ffiWorkspaceBusybox;
        guest-kernel = pkgs.linux;
        guest-initramfs = guestInitramfs;
      };

      devShells.${system}.default = pkgs.mkShell {
        packages = with pkgs; [
          nixfmt-tree
          deadnix
          statix
          lean4
          cloud-hypervisor
          virtiofsd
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

        microvm-rust =
          pkgs.runCommandCC "microvm-rust"
            {
              nativeBuildInputs = [
                pkgs.cargo
                pkgs.rustc
                pkgs.clippy
                pkgs.rustfmt
              ];
            }
            ''
              export CARGO_TARGET_DIR="$TMPDIR/target"
              cargo fmt --manifest-path ${self}/crates/guest-shim/Cargo.toml --check
              cargo test --offline --manifest-path ${self}/crates/guest-shim/Cargo.toml
              cargo clippy --offline --manifest-path ${self}/crates/guest-shim/Cargo.toml --all-targets -- -D warnings
              cargo fmt --manifest-path ${self}/crates/vmm/Cargo.toml --check
              cargo test --offline --manifest-path ${self}/crates/vmm/Cargo.toml
              cargo clippy --offline --manifest-path ${self}/crates/vmm/Cargo.toml --all-targets -- -D warnings
              touch $out
            '';

        ffi-notes-svc = ffiNotesSvc;
        ffi-workspace-busybox = ffiWorkspaceBusybox;
        guest-initramfs = guestInitramfs;
      };
    };
}
