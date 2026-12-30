{
  pkgs,
  alembic,
  alembicctl,
  alembicVerify,
  ffiWorkspaceBusybox,
  guestInitramfs,
  kernel ? pkgs.linux,
}:
let
  initramfsLib = import ./lib-initramfs.nix { inherit pkgs; };

  runtimeModules = [
    "kvm_intel"
    "kvm_amd"
    "virtio_blk"
    "crc32c-cryptoapi"
    "btrfs"
    "vhost_vsock"
    "virtio_pci"
    "loop"
  ];

  binDir = pkgs.symlinkJoin {
    name = "alembic-runtime-test-bin";
    paths = [
      alembic
      alembicctl
      alembicVerify
      pkgs.btrfs-progs
      pkgs.cloud-hypervisor
      pkgs.virtiofsd
      pkgs.util-linux
      pkgs.busybox
    ];
  };

  unpackModules = initramfsLib.mkUnpackModulesClosure kernel runtimeModules;

  runtimeTestInitramfs =
    pkgs.runCommand "alembic-runtime-test-initramfs.cpio.gz"
      {
        nativeBuildInputs = [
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
        done < ${
          pkgs.closureInfo {
            rootPaths = [
              binDir
              alembic
              alembicctl
              alembicVerify
              pkgs.btrfs-progs
              pkgs.cloud-hypervisor
              pkgs.virtiofsd
              pkgs.util-linux
              pkgs.busybox
            ];
          }
        }/store-paths

        cp -a ${binDir}/bin/. "$work/bin/"
        printf 'root:x:0:0:root:/root:/bin/sh\nalice:x:1000:1000:Alembic operator:/tmp/alice:/bin/sh\nbob:x:1001:1001:Unprivileged:/tmp/bob:/bin/sh\nalembic-planner:x:65534:65534:Alembic planner:/:/bin/false\n' > "$work/etc/passwd"
        printf 'root:x:0:\nalembic:x:990:alice\nalice:x:1000:\nbob:x:1001:\nalembic-planner:x:65534:\n' > "$work/etc/group"

        cp ${kernel}/bzImage "$work/opt/alembic/bzImage"
        cp ${guestInitramfs} "$work/opt/alembic/guest-initramfs.cpio.gz"
        cp -a ${ffiWorkspaceBusybox} "$work/opt/alembic/ffi-workspace-busybox"

        cat > "$work/init" <<'EOF'
        #!/bin/busybox sh
        if [ ! -f /.switched ]; then
          /bin/busybox mkdir -p /newroot
          /bin/busybox mount -t tmpfs -o size=1536M tmpfs /newroot
          /bin/busybox cp -a /nix /opt /modules /bin /etc /init /newroot/
          /bin/busybox mkdir -p /newroot/proc /newroot/sys /newroot/dev /newroot/tmp /newroot/run /newroot/var/lib/alembic
          : > /newroot/.switched
          exec /bin/busybox switch_root /newroot /init
        fi
        /bin/busybox mount -t proc proc /proc
        /bin/busybox mount -t sysfs sysfs /sys
        /bin/busybox mount -t devtmpfs devtmpfs /dev
        /bin/busybox mkdir -p /dev/shm /sys/fs/cgroup /run /tmp /var/lib/alembic
        /bin/busybox mount -t tmpfs tmpfs /dev/shm
        /bin/busybox mount -t cgroup2 cgroup2 /sys/fs/cgroup
        /bin/busybox mount -t tmpfs tmpfs /run
        /bin/busybox mount -t tmpfs tmpfs /tmp
        for m in /modules/*.ko; do
          [ -f "$m" ] && /bin/busybox insmod "$m" 2>/dev/null || true
        done
        i=0
        while [ ! -b /dev/vda ] && [ "$i" -lt 50 ]; do
          /bin/busybox sleep 0.1
          i=$((i + 1))
        done
        /bin/mkfs.btrfs -f -O squota /dev/vda >/tmp/mkfs.log 2>&1 || { /bin/busybox cat /tmp/mkfs.log; /bin/busybox poweroff -f; }
        /bin/busybox mount -t btrfs /dev/vda /var/lib/alembic
        /bin/alembic-runtime-selftest
        rc=$?
        /bin/busybox sync
        /bin/busybox umount /var/lib/alembic 2>/dev/null || true
        if [ "$rc" -ne 0 ]; then
          echo "ALEMBIC_RUNTIME_INIT_RC=$rc"
        fi
        /bin/busybox poweroff -f
        EOF
        chmod +x "$work/init"

        ${unpackModules}
        ${initramfsLib.packInitramfsCmd}
      '';

  runtimeQemuTest = pkgs.writeShellApplication {
    name = "alembicd-runtime-qemu-test";
    runtimeInputs = [
      pkgs.qemu_kvm
      pkgs.coreutils
      pkgs.gnugrep
    ];
    text = ''
      set -euo pipefail
      WORK="$(mktemp -d)"
      trap 'rm -rf "$WORK"' EXIT
      DISK="$WORK/alembic-runtime-btrfs.img"
      truncate -s 512M "$DISK"
      LOG="$WORK/runtime.log"

      qemu-system-x86_64 \
        -enable-kvm \
        -cpu host \
        -m 2048 \
        -smp 2 \
        -nographic \
        -no-reboot \
        -kernel ${kernel}/bzImage \
        -initrd ${runtimeTestInitramfs} \
        -append "console=ttyS0 quiet rdinit=/init panic=-1" \
        -drive "file=$DISK,format=raw,if=virtio,cache=writethrough" \
        >"$LOG" 2>&1

      grep -E '^ALEMBIC_RUNTIME_' "$LOG" || { cat "$LOG"; exit 1; }
      for marker in \
        "ALEMBIC_RUNTIME_DOCTOR=PASS" \
        "ALEMBIC_RUNTIME_CGROUP_SECRET=PASS" \
        "ALEMBIC_RUNTIME_SQUOTA_ENOSPC=PASS" \
        "ALEMBIC_RUNTIME_NONROOT_OPERATOR=PASS" \
        "ALEMBIC_RUNTIME_CROSS_UID=PASS" \
        "ALEMBIC_RUNTIME_LOOPBACK_BTRFS=PASS" \
        "ALEMBIC_RUNTIME_QEMU_TEST=PASS"; do
        if ! grep -Fq "$marker" "$LOG"; then
          echo "FAIL: missing marker $marker" >&2
          cat "$LOG" >&2
          exit 1
        fi
      done
      if grep -Eq '^ALEMBIC_RUNTIME_ERROR=|^ALEMBIC_RUNTIME_INIT_RC=' "$LOG"; then
        echo "FAIL: runtime test reported error:" >&2
        cat "$LOG" >&2
        exit 1
      fi
      echo "PASS: standalone alembicd QEMU runtime test (doctor, cgroup+secret, squota ENOSPC, cross-UID) succeeded!"
    '';
  };
in
{
  inherit runtimeQemuTest runtimeTestInitramfs;
}
