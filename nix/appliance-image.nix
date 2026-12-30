{
  pkgs,
  alembic,
  abBoot,
  ffiNotesSvc,
  ffiWorkspaceBusybox,
  guestInitramfs,
  fixturesDir,
  applianceInitBin,
  alembicVerify ? null,
  ffiSqlite ? null,
  signingKeyFile ? null,
  kernel ? pkgs.linux,
}:
let
  inherit (pkgs) lib;
  initramfsLib = import ./lib-initramfs.nix { inherit pkgs; };
  # Deterministic build-time dev Ed25519 seed (NEVER shipped inside the initramfs;
  # only the derived public verifying key and signed generation JSONs enter `$work`).
  devSigningKeyHex = "0101010101010101010101010101010101010101010101010101010101010101";

  # Declarative root kernel modules resolved via pkgs.makeModulesClosure for
  # QEMU virtio-blk, real Btrfs CoW storage, nested KVM, and vhost-vsock.
  applianceModules = [
    "kvm_intel"
    "kvm_amd"
    "virtio_blk"
    "crc32c-cryptoapi"
    "btrfs"
    "vhost_vsock"
    "virtio_pci"
    "loop"
  ];

  # Declarative /bin directory for the pure-Rust PID 1 init (zero shell /init, zero systemd).
  binDir = pkgs.symlinkJoin {
    name = "alembic-appliance-bin";
    paths = [
      alembic
      pkgs.btrfs-progs
      pkgs.cloud-hypervisor
      pkgs.virtiofsd
      pkgs.busybox
    ];
  };

  unpackModules = initramfsLib.mkUnpackModulesClosure kernel applianceModules;

  mkApplianceInitramfs =
    {
      includeTestRunner ? false,
    }:
    assert includeTestRunner -> alembicVerify != null;
    let
      name =
        if includeTestRunner then
          "alembic-test-appliance-initramfs.cpio.gz"
        else
          "alembic-appliance-initramfs.cpio.gz";
      closure = pkgs.closureInfo {
        rootPaths = [
          applianceInitBin
          binDir
          alembic
          pkgs.btrfs-progs
          pkgs.cloud-hypervisor
          pkgs.virtiofsd
          pkgs.busybox
        ]
        ++ lib.optional includeTestRunner alembicVerify;
      };
    in
    pkgs.runCommand name
      {
        nativeBuildInputs = [
          abBoot
          pkgs.cpio
          pkgs.gzip
        ];
      }
      ''
        work=$(mktemp -d)
        mkdir -p "$work/nix/store" "$work/modules" "$work/bin" "$work/etc/alembic" "$work/opt/alembic" \
          "$work/proc" "$work/sys" "$work/dev" "$work/tmp" "$work/run" "$work/var/lib/alembic"

        while read -r storePath; do
          cp -a "$storePath" "$work/nix/store/"
        done < ${closure}/store-paths

        if [ -x "${applianceInitBin}/bin/alembic-appliance-init" ]; then
          ln -s "${applianceInitBin}/bin/alembic-appliance-init" "$work/init"
        else
          ln -s "${applianceInitBin}" "$work/init"
        fi

        cp -a ${binDir}/bin/. "$work/bin/"
        printf 'root:x:0:0:root:/root:/bin/sh\nalembic-planner:x:999:999:alembic-planner:/nonexistent:/sbin/nologin\nnobody:x:65534:65534:nobody:/nonexistent:/sbin/nologin\n' > "$work/etc/passwd"
        printf 'root:x:0:\nalembic-planner:x:999:\nnogroup:x:65534:\n' > "$work/etc/group"

        cp ${kernel}/bzImage "$work/opt/alembic/bzImage"
        cp ${guestInitramfs} "$work/opt/alembic/guest-initramfs.cpio.gz"
        cp -a ${ffiNotesSvc} "$work/opt/alembic/ffi-notes-svc"
        cp -a ${ffiWorkspaceBusybox} "$work/opt/alembic/ffi-workspace-busybox"
        ${lib.optionalString (ffiSqlite != null) ''
          cp -a ${ffiSqlite} "$work/opt/alembic/ffi-sqlite"
        ''}
        cp -a ${fixturesDir} "$work/opt/alembic/fixtures"

        keyfile=""
        cleanup() {
          if [ -n "$keyfile" ]; then
            rm -f "$keyfile"
          fi
        }
        trap cleanup EXIT
        ${
          if signingKeyFile != null then
            ''keypath="${signingKeyFile}"''
          else
            ''
              keyfile=$(mktemp)
              printf '%s\n' '${devSigningKeyHex}' > "$keyfile"
              chmod 0400 "$keyfile"
              keypath="$keyfile"
            ''
        }

        alembic-ab pubkey --signing-key-file "$keypath" > "$work/etc/alembic/ab-verifying-key.hex"
        chmod 0444 "$work/etc/alembic/ab-verifying-key.hex"

        printf '1\n' > "$work/etc/alembic/ab-min-security-version"
        chmod 0444 "$work/etc/alembic/ab-min-security-version"

        alembic-ab sign-gen \
          --id gen-1 \
          --version 1 \
          --security-version 1 \
          --file "${alembic}/bin/alembicd" \
          --signing-key-file "$keypath" \
          > "$work/opt/alembic/seed-gen.json"

        ${lib.optionalString includeTestRunner ''
          ln -s "${alembicVerify}/bin/alembic-appliance-selftest" "$work/opt/alembic/test-runner"
          alembic-ab sign-gen \
            --id gen-2 \
            --version 2 \
            --security-version 2 \
            --file "${alembic}/bin/alembicd" \
            --signing-key-file "$keypath" \
            > "$work/opt/alembic/gen-2.json"
          alembic-ab sign-gen \
            --id gen-3 \
            --version 3 \
            --security-version 3 \
            --file "${alembic}/bin/alembicd" \
            --signing-key-file "$keypath" \
            > "$work/opt/alembic/gen-3.json"
        ''}

        ${unpackModules}
        ${initramfsLib.packInitramfsCmd}
      '';

  applianceInitramfs = mkApplianceInitramfs { includeTestRunner = false; };
  testApplianceInitramfs = mkApplianceInitramfs { includeTestRunner = true; };

  vmRunner = pkgs.writeShellApplication {
    name = "alembic-vm";
    runtimeInputs = [ pkgs.qemu_kvm ];
    text = ''
      DISK="''${ALEMBIC_VM_DISK:-/tmp/alembic-state-disk.img}"
      EXTRA_CMDLINE="''${ALEMBIC_VM_CMDLINE:-}"
      if [ ! -f "$DISK" ]; then
        truncate -s 512M "$DISK"
      fi
      exec qemu-system-x86_64 \
        -enable-kvm \
        -cpu host \
        -m 2048 \
        -smp 2 \
        -nographic \
        -no-reboot \
        -kernel ${kernel}/bzImage \
        -initrd ${applianceInitramfs} \
        -append "console=ttyS0 quiet rdinit=/init $EXTRA_CMDLINE" \
        -drive "file=$DISK,format=raw,if=virtio"
    '';
  };

  applianceQemuTest = pkgs.writeShellApplication {
    name = "alembic-appliance-qemu-test";
    runtimeInputs = [
      pkgs.qemu_kvm
      pkgs.coreutils
      pkgs.gnugrep
    ];
    text = ''
      set -euo pipefail

      WORK="$(mktemp -d)"
      trap 'rm -rf "$WORK"' EXIT
      DISK="$WORK/alembic-appliance-btrfs.img"
      truncate -s 512M "$DISK"

      run_boot() {
        local boot_num="$1"
        local stage="$2"
        local log="$WORK/boot-$boot_num.log"
        echo "=== Appliance QEMU Boot $boot_num ($stage) ==="
        qemu-system-x86_64 \
          -enable-kvm \
          -cpu host \
          -m 2048 \
          -smp 2 \
          -nographic \
          -no-reboot \
          -kernel ${kernel}/bzImage \
          -initrd ${testApplianceInitramfs} \
          -append "console=ttyS0 quiet rdinit=/init panic=-1 alembic.selftest=$stage" \
          -drive "file=$DISK,format=raw,if=virtio,cache=writethrough" \
          >"$log" 2>&1
        grep -E '^ALEMBIC_APPLIANCE_' "$log" || { cat "$log"; exit 1; }
      }

      assert_boot() {
        local boot_num="$1"
        local pattern="$2"
        local log="$WORK/boot-$boot_num.log"
        if ! grep -Fq "$pattern" "$log"; then
          echo "FAIL: Boot $boot_num missing expected line: $pattern" >&2
          echo "--- Boot $boot_num full log ---" >&2
          cat "$log" >&2
          exit 1
        fi
        if grep -Eq 'ALEMBIC_APPLIANCE_ERROR=|alembic-appliance-init: fatal:' "$log"; then
          echo "FAIL: Boot $boot_num reported error:" >&2
          cat "$log" >&2
          exit 1
        fi
      }

      # Boot 1: Init Slot A (gen-1), drive live /run/alembic/control.sock selftest,
      # verify cgroup v2 leaf + non-root 0-cap guest + Btrfs squota ENOSPC,
      # commit hello.txt on persistent Btrfs, and stage signed gen-2 into Slot B.
      run_boot 1 selftest
      assert_boot 1 "State disk: /var/lib/alembic (driver=btrfs)"
      assert_boot 1 "ALEMBIC_APPLIANCE_BOOT kind=confirmed slot=a gen=gen-1 version=1 sha256_verified=true sig_verified=true security_version=1"
      assert_boot 1 "ALEMBIC_APPLIANCE_CGROUP_ACTIVE=1"
      assert_boot 1 "ALEMBIC_APPLIANCE_GUEST_NONROOT=1"
      assert_boot 1 "ALEMBIC_APPLIANCE_SQUOTA_ENOSPC=1"
      assert_boot 1 "ALEMBIC_APPLIANCE_SELFTEST=PASS"

      # Boot 2: Trial boot gen-2 on Slot B, verify SHA-256 + Ed25519 signature, power off BEFORE ConfirmBoot.
      run_boot 2 trial-crash
      assert_boot 2 "State disk: /var/lib/alembic (driver=btrfs)"
      assert_boot 2 "ALEMBIC_APPLIANCE_BOOT kind=trial slot=b gen=gen-2 version=2 sha256_verified=true sig_verified=true security_version=2"
      assert_boot 2 "ALEMBIC_APPLIANCE_TRIAL_CRASH=1"

      # Boot 3: Automatic rollback to Slot A (gen-1), verify hello.txt survived on Btrfs,
      # and stage signed gen-3 (v3, sv=3) into Slot B for Boot 4.
      run_boot 3 verify-rollback
      assert_boot 3 "State disk: /var/lib/alembic (driver=btrfs)"
      assert_boot 3 "ALEMBIC_APPLIANCE_BOOT kind=rolled_back slot=a gen=gen-1 version=1 sha256_verified=true sig_verified=true security_version=1"
      assert_boot 3 "ALEMBIC_APPLIANCE_ROLLBACK_TEST=PASS"

      # Boot 4: Trial boot gen-3 on Slot B and confirm via live Control API (`ConfirmBoot`).
      run_boot 4 confirm-trial
      assert_boot 4 "State disk: /var/lib/alembic (driver=btrfs)"
      assert_boot 4 "ALEMBIC_APPLIANCE_BOOT kind=trial slot=b gen=gen-3 version=3 sha256_verified=true sig_verified=true security_version=3"
      assert_boot 4 "ALEMBIC_APPLIANCE_CONFIRM_TEST=PASS"

      # Boot 5: Confirmed reboot on Slot B (gen-3, sv=3), verify hello.txt intact,
      # and verify validly-signed security_version=1 downgrade is rejected.
      run_boot 5 verify-confirmed
      assert_boot 5 "State disk: /var/lib/alembic (driver=btrfs)"
      assert_boot 5 "ALEMBIC_APPLIANCE_BOOT kind=confirmed slot=b gen=gen-3 version=3 sha256_verified=true sig_verified=true security_version=3"
      assert_boot 5 "ALEMBIC_APPLIANCE_CONFIRMED_REBOOT=PASS"

      echo "PASS: All 5 Alembic appliance QEMU boots (selftest -> trial-crash -> verify-rollback -> confirm-trial -> verify-confirmed) succeeded!"
    '';
  };
in
{
  inherit
    applianceInitramfs
    applianceQemuTest
    testApplianceInitramfs
    vmRunner
    ;
}
