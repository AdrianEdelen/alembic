{
  pkgs,
  guestShim,
}:
let
  inherit (pkgs) lib;
  initramfsLib = import ./lib-initramfs.nix { inherit pkgs; };

  # Declarative root kernel modules resolved via pkgs.makeModulesClosure to mount
  # virtiofs + AF_VSOCK on unmodified nixpkgs Linux.
  guestModules = [
    "virtio_pci"
    "virtiofs"
    "vmw_vsock_virtio_transport"
  ];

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
      passwdFile = pkgs.writeText "${name}-passwd" "root:x:0:0:root:/root:/bin/sh\nnobody:x:65534:65534:nobody:/nonexistent:/sbin/nologin\n";
      groupFile = pkgs.writeText "${name}-group" "root:x:0:\nnogroup:x:65534:\n";
      hostsFile = pkgs.writeText "${name}-hosts" "127.0.0.1 localhost\n";
      binDir = pkgs.symlinkJoin {
        name = "${name}-bin";
        paths = [ pkg ] ++ extraPkgs;
      };
    in
    pkgs.runCommand "alembic-ffi-${name}" { } ''
      mkdir -p $out/nix/store $out/bin $out/etc/alembic $out/var/lib/app $out/run/alembic/secrets $out/proc $out/sys $out/dev $out/tmp $out/root
      while read -r storePath; do
        cp -a "$storePath" "$out/nix/store/"
      done < ${closure}/store-paths
      ln -s ${guestShim}/bin/alembic-guest-shim $out/init
      if [ -d ${binDir}/bin ]; then
        cp -a ${binDir}/bin/. $out/bin/
      fi
      cp ${argvFile} $out/etc/alembic/argv
      cp ${passwdFile} $out/etc/passwd
      cp ${groupFile} $out/etc/group
      cp ${hostsFile} $out/etc/hosts
    '';

  mkFfiSqliteImage =
    {
      name ? "sqlite",
      cmd ? [
        "/bin/sqlite3"
        "--version"
      ],
    }:
    mkFfiImage {
      inherit name cmd;
      pkg = pkgs.sqlite;
      extraPkgs = [ pkgs.busybox ];
    };

  ffiSqlite = mkFfiSqliteImage { };

  mkGuestInitramfs =
    {
      kernel ? pkgs.linux,
    }:
    let
      shimClosure = pkgs.closureInfo { rootPaths = [ guestShim ]; };
      unpackModules = initramfsLib.mkUnpackModulesClosure kernel guestModules;
    in
    pkgs.runCommand "alembic-guest-initramfs.cpio.gz"
      {
        nativeBuildInputs = [
          pkgs.cpio
          pkgs.gzip
        ];
      }
      ''
        work=$(mktemp -d)
        mkdir -p "$work/nix/store" "$work/modules" "$work/proc" "$work/sys" "$work/dev" "$work/newroot"
        while read -r storePath; do
          cp -a "$storePath" "$work/nix/store/"
        done < ${shimClosure}/store-paths
        ln -s ${guestShim}/bin/alembic-guest-shim "$work/init"
        ${unpackModules}
        ${initramfsLib.packInitramfsCmd}
      '';
in
{
  inherit
    mkFfiImage
    mkFfiSqliteImage
    ffiSqlite
    mkGuestInitramfs
    ;
}
