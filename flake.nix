{
  description = "Alembic — minimal functional, capability-based OS with a formally verified core";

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

      # Single-source workspace crate builder using the root Cargo.lock.
      mkCratePkg =
        pname: extra:
        pkgs.rustPlatform.buildRustPackage (
          {
            inherit pname;
            version = "0.1.0";
            src = ./.;
            cargoLock.lockFile = ./Cargo.lock;
            cargoBuildFlags = [
              "-p"
              pname
            ];
            cargoTestFlags = [
              "-p"
              pname
            ];
          }
          // extra
        );

      gatekeeperPkg = mkCratePkg "alembic-gatekeeper" { };
      stateBtrfsPkg = mkCratePkg "state-btrfs" { };
      guestShimPkg = mkCratePkg "alembic-guest-shim" { };
      vmmPkg = mkCratePkg "alembic-vmm" { };
      applianceInitPkg = mkCratePkg "alembic-appliance-init" { };
      secretBrokerPkg = mkCratePkg "alembic-secret-broker" { };
      egressProxyPkg = mkCratePkg "alembic-egress-proxy" { };
      ingressProxyPkg = mkCratePkg "alembic-ingress-proxy" { };
      abBootPkg = mkCratePkg "alembic-ab-boot" { };
      ociFetcherPkg = mkCratePkg "alembic-oci-fetcher" { };

      ffiImages = import ./nix/ffi-image.nix {
        inherit pkgs;
        guestShim = guestShimPkg;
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

      ffiOciFetcher = ffiImages.mkFfiImage {
        name = "oci-fetcher";
        pkg = ociFetcherPkg;
        extraPkgs = [ pkgs.busybox ];
        cmd = [ "/bin/alembic-oci-fetch" ];
      };

      guestInitramfs = ffiImages.mkGuestInitramfs {
        kernel = pkgs.linux;
      };

      ociPythonLayer =
        pkgs.runCommand "alembic-python-oci-layer.tar.gz"
          {
            nativeBuildInputs = [
              pkgs.gnutar
              pkgs.gzip
            ];
          }
          ''
            work=$(mktemp -d)
            mkdir -p "$work/nix/store" "$work/usr/local/bin" "$work/bin" "$work/opt/work" "$work/tmp"
            while read -r storePath; do
              cp -a "$storePath" "$work/nix/store/"
            done < ${pkgs.closureInfo { rootPaths = [ pkgs.python3Minimal ]; }}/store-paths
            chmod -R u+w "$work"
            ln -sr "$work${pkgs.python3Minimal}/bin/python3" "$work/usr/local/bin/python3"
            find "$work" -type l | while read -r link; do
              target=$(readlink "$link")
              case "$target" in
                /*)
                  if [ -e "$work$target" ] || [ -L "$work$target" ]; then
                    ln -sfr "$work$target" "$link"
                  fi
                  ;;
              esac
            done
            tar -C "$work" -czf "$out" .
          '';

      alembicEnvWrapperArgs = ''
        --set-default ALEMBIC_KERNEL "${pkgs.linux}/bzImage" \
        --set-default ALEMBIC_INITRAMFS "${guestInitramfs}" \
        --set-default ALEMBIC_FFI_NOTES_SVC "${ffiNotesSvc}" \
        --set-default ALEMBIC_FFI_WORKSPACE "${ffiWorkspaceBusybox}" \
        --set-default ALEMBIC_FFI_SQLITE "${ffiImages.ffiSqlite}" \
        --set-default ALEMBIC_FFI_OCI_FETCHER "${ffiOciFetcher}" \
        --set-default ALEMBIC_CLOUD_HYPERVISOR "${pkgs.cloud-hypervisor}/bin/cloud-hypervisor" \
        --set-default ALEMBIC_VIRTIOFSD "${pkgs.virtiofsd}/bin/virtiofsd"
      '';

      alembicPkg = mkCratePkg "alembic" {
        nativeBuildInputs = [ pkgs.makeWrapper ];
        postInstall = ''
          wrapProgram $out/bin/alembicd ${alembicEnvWrapperArgs}
        '';
      };

      alembicctlPkg = mkCratePkg "alembicctl" { };
      alembicMcpPkg = mkCratePkg "alembic-mcp" { };

      alembicVerifyPkg = mkCratePkg "alembic-verify" {
        nativeBuildInputs = [ pkgs.makeWrapper ];
        postInstall = ''
          wrapProgram $out/bin/alembic-verify \
            --set-default ALEMBIC_OCI_PYTHON_LAYER "${ociPythonLayer}" \
            --set-default ALEMBIC_STATIC_BUSYBOX "${pkgs.pkgsStatic.busybox}/bin/busybox" \
            ${alembicEnvWrapperArgs}
        '';
      };

      appliance = import ./nix/appliance-image.nix {
        inherit
          pkgs
          ffiNotesSvc
          ffiWorkspaceBusybox
          guestInitramfs
          ;
        inherit (ffiImages) ffiSqlite;
        alembic = alembicPkg;
        alembicVerify = alembicVerifyPkg;
        abBoot = abBootPkg;
        applianceInitBin = applianceInitPkg;
        fixturesDir = ./tests/fixtures/gatekeeper;
        kernel = pkgs.linux;
      };

      runtimeQemu = import ./nix/runtime-qemu-test.nix {
        inherit
          pkgs
          ffiWorkspaceBusybox
          guestInitramfs
          ;
        alembic = alembicPkg;
        alembicctl = alembicctlPkg;
        alembicVerify = alembicVerifyPkg;
        kernel = pkgs.linux;
      };

      alembicdModule = import ./nix/nixos-module.nix alembicPkg;

      leanIds = pkgs.runCommand "lean-ids" { nativeBuildInputs = [ pkgs.lean4 ]; } ''
        mkdir -p $out
        lean -DwarningAsError=true --root=${self}/proofs -o $out/Ids.olean ${self}/proofs/Ids.lean
      '';

      leanJsonUtil = pkgs.runCommand "lean-json-util" { nativeBuildInputs = [ pkgs.lean4 ]; } ''
        mkdir -p $out
        lean -DwarningAsError=true --root=${self}/proofs -o $out/JsonUtil.olean ${self}/proofs/JsonUtil.lean
      '';

      mkLeanProof =
        name: modName: checkFile:
        pkgs.runCommand name { nativeBuildInputs = [ pkgs.lean4 ]; } ''
          mkdir -p $out
          LEAN_PATH=${leanIds} lean -DwarningAsError=true --root=${self}/proofs -o $out/${modName}.olean ${self}/proofs/${modName}.lean
          LEAN_PATH=$out:${leanIds}:${leanJsonUtil} lean -DwarningAsError=true ${self}/proofs/${checkFile}
        '';

      gatekeeperProof = mkLeanProof "gatekeeper-proof" "Gatekeeper" "CheckFixture.lean";
      abBootProof = mkLeanProof "ab-boot-proof" "AbBoot" "CheckAbBoot.lean";
      stateMachineProof = mkLeanProof "state-machine-proof" "StateMachine" "CheckStateMachine.lean";
    in
    {
      packages.${system} = {
        default = alembicPkg;
        alembic = alembicPkg;
        alembicctl = alembicctlPkg;
        alembic-mcp = alembicMcpPkg;
        oci-fetcher = ociFetcherPkg;
        ffi-oci-fetcher = ffiOciFetcher;
        alembic-verify = alembicVerifyPkg;
        alembic-vm = appliance.vmRunner;
        alembic-appliance-initramfs = appliance.applianceInitramfs;
        appliance-qemu-test = appliance.applianceQemuTest;
        alembicd-runtime-qemu-test = runtimeQemu.runtimeQemuTest;
        appliance-init = applianceInitPkg;
        secret-broker = secretBrokerPkg;
        egress-proxy = egressProxyPkg;
        ingress-proxy = ingressProxyPkg;
        ab-boot = abBootPkg;
        gatekeeper = gatekeeperPkg;
        state-btrfs = stateBtrfsPkg;
        guest-shim = guestShimPkg;
        vmm = vmmPkg;
        ffi-notes-svc = ffiNotesSvc;
        ffi-workspace-busybox = ffiWorkspaceBusybox;
        ffi-sqlite = ffiImages.ffiSqlite;
        guest-kernel = pkgs.linux;
        guest-initramfs = guestInitramfs;
      };

      nixosModules = {
        alembicd = alembicdModule;
        default = alembicdModule;
      };

      apps.${system}.alembicd = {
        type = "app";
        program = "${alembicPkg}/bin/alembicd";
      };

      devShells.${system}.default = pkgs.mkShell {
        packages = with pkgs; [
          nixfmt-tree
          deadnix
          statix
          lean4
          btrfs-progs
          cloud-hypervisor
          virtiofsd
          qemu_kvm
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
        ab-boot-proof = abBootProof;
        state-machine-proof = stateMachineProof;

        gatekeeper-diff =
          pkgs.runCommand "gatekeeper-diff"
            {
              nativeBuildInputs = [
                alembicVerifyPkg
                pkgs.lean4
              ];
            }
            ''
              LEAN_PATH=${gatekeeperProof}:${leanIds}:${leanJsonUtil} \
                alembic-fuzz-diff gatekeeper-fixtures --trusted-keys ${self}/tests/fixtures/gatekeeper/trusted_override_pubkeys.json ${self}/tests/fixtures/gatekeeper ${self}/proofs/CheckFixture.lean
              LEAN_PATH=${gatekeeperProof}:${leanIds}:${leanJsonUtil} \
                alembic-fuzz-diff gatekeeper 100 ${self}/proofs/CheckFixture.lean
              LEAN_PATH=${gatekeeperProof}:${leanIds}:${leanJsonUtil} \
                alembic-fuzz-diff planner-taint 100 ${self}/proofs/CheckFixture.lean
              touch $out
            '';

        ab-boot-diff =
          pkgs.runCommand "ab-boot-diff"
            {
              nativeBuildInputs = [
                alembicVerifyPkg
                pkgs.lean4
              ];
            }
            ''
              LEAN_PATH=${abBootProof}:${leanIds}:${leanJsonUtil} \
                alembic-fuzz-diff ab-boot 100 ${self}/proofs/CheckAbBoot.lean
              touch $out
            '';

        state-btrfs-diff =
          pkgs.runCommand "state-btrfs-diff"
            {
              nativeBuildInputs = [
                alembicVerifyPkg
                pkgs.lean4
              ];
            }
            ''
              LEAN_PATH=${stateMachineProof}:${leanIds}:${leanJsonUtil} \
                alembic-fuzz-diff state-btrfs 50 ${self}/proofs/CheckStateMachine.lean
              touch $out
            '';

        workspace-rust = alembicPkg.overrideAttrs (old: {
          pname = "alembic-workspace-rust-check";
          nativeBuildInputs = (old.nativeBuildInputs or [ ]) ++ [
            pkgs.clippy
            pkgs.rustfmt
          ];
          dontBuild = true;
          doCheck = true;
          checkPhase = ''
            runHook preCheck
            cargo fmt --all -- --check
            cargo clippy --offline --workspace --all-targets -- -D warnings
            cargo clippy --offline -p alembic-egress-proxy -p alembic-oci-fetcher --all-targets --features test-hooks -- -D warnings
            cargo test --offline --workspace
            cargo test --offline -p alembic-egress-proxy -p alembic-oci-fetcher --features test-hooks
            runHook postCheck
          '';
          installPhase = ''
            touch $out
          '';
        });

        ffi-notes-svc = ffiNotesSvc;
        ffi-workspace-busybox = ffiWorkspaceBusybox;
        ffi-sqlite = ffiImages.ffiSqlite;
        guest-initramfs = guestInitramfs;
        appliance-initramfs = appliance.applianceInitramfs;
        ingress-proxy = ingressProxyPkg;
        alembicctl = alembicctlPkg;
        alembic-mcp = alembicMcpPkg;
        oci-fetcher = ociFetcherPkg;
        ffi-oci-fetcher = ffiOciFetcher;

        nixos-module-eval =
          let
            evalBase = nixpkgs.lib.nixosSystem {
              inherit system;
              modules = [
                alembicdModule
                {
                  boot.loader.grub.enable = false;
                  fileSystems."/" = {
                    device = "nodev";
                    fsType = "tmpfs";
                  };
                  system.stateVersion = "24.11";
                  services.alembic = {
                    enable = true;
                    branchQuotaBytes = 1073741824;
                    agentMemoryMib = 512;
                    boxPidsMax = 128;
                    egressIoTimeoutSecs = 120;
                  };
                }
              ];
            };
            evalLoop = nixpkgs.lib.nixosSystem {
              inherit system;
              modules = [
                alembicdModule
                {
                  boot.loader.grub.enable = false;
                  fileSystems."/" = {
                    device = "nodev";
                    fsType = "tmpfs";
                  };
                  system.stateVersion = "24.11";
                  services.alembic = {
                    enable = true;
                    loopbackBtrfs.enable = true;
                  };
                }
              ];
            };
          in
          pkgs.writeText "nixos-module-eval" (
            builtins.toJSON {
              execStart = evalBase.config.systemd.services.alembicd.serviceConfig.ExecStart;
              delegate = evalBase.config.systemd.services.alembicd.serviceConfig.Delegate;
              delegateSubgroup = evalBase.config.systemd.services.alembicd.serviceConfig.DelegateSubgroup;
              protectHome = evalBase.config.systemd.services.alembicd.serviceConfig.ProtectHome;
              inherit (evalBase.config.services.alembic) operatorGroup;
              plannerUid = evalBase.config.users.users.alembic-planner.uid;
              loopbackExecStart = evalLoop.config.systemd.services.alembicd.serviceConfig.ExecStart;
              loopbackRequiresMountsFor = evalLoop.config.systemd.services.alembicd.unitConfig.RequiresMountsFor;
              loopbackMountCount = builtins.length evalLoop.config.systemd.mounts;
            }
          );
      };
    };
}
