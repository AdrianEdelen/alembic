{
  pkgs,
  guestShim,
}:
let
  inherit (pkgs) lib;

  # Dependency-ordered stock kernel modules needed to mount virtiofs + AF_VSOCK
  # on unmodified nixpkgs Linux (where virtio_pci, virtiofs, and vsock are =m).
  guestModules = [
    "kernel/drivers/virtio/virtio_ring.ko.xz"
    "kernel/drivers/virtio/virtio.ko.xz"
    "kernel/drivers/virtio/virtio_pci_legacy_dev.ko.xz"
    "kernel/drivers/virtio/virtio_pci_modern_dev.ko.xz"
    "kernel/drivers/virtio/virtio_pci.ko.xz"
    "kernel/fs/fuse/fuse.ko.xz"
    "kernel/fs/fuse/virtiofs.ko.xz"
    "kernel/net/vmw_vsock/vsock.ko.xz"
    "kernel/net/vmw_vsock/vmw_vsock_virtio_transport_common.ko.xz"
    "kernel/net/vmw_vsock/vmw_vsock_virtio_transport.ko.xz"
  ];
in
{
  mkFfiImage =
    {
      name,
      pkg,
      cmd,
      extraPkgs ? [ ],
    }:
    let
      closure = pkgs.closureInfo {
        rootPaths = [
          guestShim
          pkg
        ]
        ++ extraPkgs;
      };
      argvFile = pkgs.writeText "${name}-argv" (lib.concatStringsSep "\n" cmd + "\n");
      passwdFile = pkgs.writeText "${name}-passwd" "root:x:0:0:root:/root:/bin/sh\n";
      groupFile = pkgs.writeText "${name}-group" "root:x:0:\n";
      hostsFile = pkgs.writeText "${name}-hosts" "127.0.0.1 localhost\n";
      binDir = pkgs.symlinkJoin {
        name = "${name}-bin";
        paths = [ pkg ] ++ extraPkgs;
      };
    in
    pkgs.runCommand "pureos-ffi-${name}" { } ''
      mkdir -p $out/nix/store $out/bin $out/etc/pureos $out/var/lib/app $out/proc $out/sys $out/dev $out/tmp $out/root
      while read -r storePath; do
        cp -a "$storePath" "$out/nix/store/"
      done < ${closure}/store-paths
      ln -s ${guestShim}/bin/pureos-guest-shim $out/init
      if [ -d ${binDir}/bin ]; then
        cp -a ${binDir}/bin/. $out/bin/
      fi
      cp ${argvFile} $out/etc/pureos/argv
      cp ${passwdFile} $out/etc/passwd
      cp ${groupFile} $out/etc/group
      cp ${hostsFile} $out/etc/hosts
    '';

  mkGuestInitramfs =
    {
      kernel ? pkgs.linux,
    }:
    let
      shimClosure = pkgs.closureInfo { rootPaths = [ guestShim ]; };
      unpackModules = lib.imap0 (
        idx: relPath:
        let
          prefix = lib.fixedWidthNumber 2 idx;
          base = lib.removeSuffix ".xz" (builtins.baseNameOf relPath);
        in
        "xz -dc ${kernel.modules}/lib/modules/${kernel.modDirVersion}/${relPath} > \"$work/modules/${prefix}-${base}\""
      ) guestModules;
    in
    pkgs.runCommand "pureos-guest-initramfs.cpio.gz"
      {
        nativeBuildInputs = [
          pkgs.cpio
          pkgs.gzip
          pkgs.xz
        ];
      }
      ''
        work=$(mktemp -d)
        mkdir -p "$work/nix/store" "$work/modules" "$work/proc" "$work/sys" "$work/dev" "$work/newroot"
        while read -r storePath; do
          cp -a "$storePath" "$work/nix/store/"
        done < ${shimClosure}/store-paths
        ln -s ${guestShim}/bin/pureos-guest-shim "$work/init"
        ${lib.concatStringsSep "\n" unpackModules}
        (cd "$work" && find . -print0 | LC_ALL=C sort -z | cpio --null -o -H newc --reproducible | gzip -1n > "$out")
      '';
}
