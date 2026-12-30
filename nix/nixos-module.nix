defaultPackage:
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.alembic;
  jsonFormat = pkgs.formats.json { };

  rawConfig = {
    cgroup_strict = cfg.cgroupStrict;
    egress_policies = cfg.egressPolicies;
    allowed_rootfs = cfg.allowedRootfs;
    operator_group = cfg.operatorGroup;
    planner_group = cfg.plannerGroup;
  }
  // lib.optionalAttrs (cfg.maxImportBytes != null) {
    max_import_bytes = cfg.maxImportBytes;
  }
  // lib.optionalAttrs (cfg.maxImportEntries != null) {
    max_import_entries = cfg.maxImportEntries;
  }
  // lib.optionalAttrs (cfg.plannerUid != null) {
    planner_uid = cfg.plannerUid;
  }
  // lib.optionalAttrs (cfg.plannerUid == null) {
    planner_user = cfg.plannerUser;
  }
  // lib.optionalAttrs (cfg.branchQuotaBytes != null) {
    branch_quota_bytes = cfg.branchQuotaBytes;
  }
  // lib.optionalAttrs (cfg.secretsVault != null) {
    secrets_vault = cfg.secretsVault;
  }
  // lib.optionalAttrs (cfg.secretsKeyFile != null) {
    secrets_key_file = cfg.secretsKeyFile;
  }
  // lib.optionalAttrs (cfg.secretsRamRoot != null) {
    secrets_ram_root = cfg.secretsRamRoot;
  }
  // lib.optionalAttrs (cfg.extraCaCert != null) {
    extra_ca_cert = cfg.extraCaCert;
  }
  // lib.optionalAttrs (cfg.assets != { }) {
    inherit (cfg) assets;
  };

  configFile = jsonFormat.generate "alembicd.json" rawConfig;
in
{
  options.services.alembic = {
    enable = lib.mkEnableOption "Alembic host capability runtime daemon (alembicd)";

    package = lib.mkOption {
      type = lib.types.package;
      default = defaultPackage;
      description = "Package providing alembicd.";
    };

    stateDir = lib.mkOption {
      type = lib.types.str;
      default = "/var/lib/alembic";
      description = "Persistent state root directory for alembicd volumes and snapshots.";
    };

    driver = lib.mkOption {
      type = lib.types.enum [
        "auto"
        "btrfs"
        "dir"
      ];
      default = "auto";
      description = "Storage driver selection for alembicd.";
    };

    operatorGroup = lib.mkOption {
      type = lib.types.str;
      default = "alembic";
      description = "Non-root-equivalent Unix group owning control.sock (0o660 root:alembic).";
    };

    plannerUser = lib.mkOption {
      type = lib.types.str;
      default = "alembic-planner";
      description = "Dedicated unprivileged system user allowed on planner.sock.";
    };

    plannerGroup = lib.mkOption {
      type = lib.types.str;
      default = "alembic-planner";
      description = "Group owning planner.sock for cross-UID isolation.";
    };

    plannerUid = lib.mkOption {
      type = lib.types.nullOr lib.types.int;
      default = null;
      description = "Optional static numeric UID for the untrusted planner account (null lets NixOS allocate one).";
    };

    cgroupStrict = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = "Fail closed if cgroup v2 resource delegation is unavailable.";
    };

    branchQuotaBytes = lib.mkOption {
      type = lib.types.nullOr lib.types.ints.positive;
      default = null;
      description = "Optional per-branch Btrfs qgroup/squota byte limit.";
    };

    maxImportBytes = lib.mkOption {
      type = lib.types.nullOr lib.types.ints.positive;
      default = null;
      description = "Optional maximum byte cap for streamed volume imports and exports.";
    };

    maxImportEntries = lib.mkOption {
      type = lib.types.nullOr lib.types.ints.positive;
      default = null;
      description = "Optional maximum entry count cap for streamed volume imports and exports.";
    };

    egressPolicies = lib.mkOption {
      type = lib.types.listOf jsonFormat.type;
      default = [ ];
      description = "Declarative L7 egress allowlist policies.";
    };

    allowedRootfs = lib.mkOption {
      type = lib.types.attrsOf lib.types.str;
      default = { };
      description = "Map of registered rootfs aliases to host paths.";
    };

    secretsVault = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Path to the encrypted secret vault JSON file.";
    };

    secretsKeyFile = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Path to the 32-byte/64-hex master key file for secretsVault.";
    };

    secretsRamRoot = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Verified tmpfs/ramfs root used for ephemeral secret mounts.";
    };

    extraCaCert = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Optional extra CA PEM bundle trusted by the egress proxy.";
    };

    assets = lib.mkOption {
      inherit (jsonFormat) type;
      default = { };
      description = "Optional runtime asset path overrides (kernel, initramfs, binaries, rootfs).";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = (cfg.secretsVault == null) == (cfg.secretsKeyFile == null);
        message = "services.alembic.secretsVault and services.alembic.secretsKeyFile must both be set together.";
      }
      {
        assertion = cfg.operatorGroup != cfg.plannerGroup;
        message = "services.alembic.operatorGroup and services.alembic.plannerGroup must be distinct.";
      }
    ];

    users = {
      groups = {
        ${cfg.operatorGroup} = { };
        ${cfg.plannerGroup} = { };
      };
      users.${cfg.plannerUser} = {
        isSystemUser = true;
        group = cfg.plannerGroup;
        description = "Alembic untrusted planner";
      }
      // lib.optionalAttrs (cfg.plannerUid != null) {
        uid = cfg.plannerUid;
      };
    };

    systemd.services.alembicd = {
      description = "Alembic Host Capability Runtime Daemon";
      after = [ "local-fs.target" ];
      wantedBy = [ "multi-user.target" ];
      unitConfig.ConditionPathExists = "/dev/kvm";
      serviceConfig = {
        Type = "simple";
        ExecStart = "${lib.getExe' cfg.package "alembicd"} --root ${cfg.stateDir} --driver ${cfg.driver} --config ${configFile}";
        SupplementaryGroups = [ "kvm" ];
        Delegate = true;
        DelegateControllers = [
          "cpu"
          "memory"
          "pids"
        ];
        StateDirectoryMode = "0700";
        RuntimeDirectory = "alembic";
        RuntimeDirectoryMode = "0711";
        CapabilityBoundingSet = [
          "CAP_SYS_ADMIN"
          "CAP_CHOWN"
          "CAP_DAC_OVERRIDE"
          "CAP_FOWNER"
          "CAP_SETUID"
          "CAP_SETGID"
          "CAP_KILL"
          "CAP_SYS_CHROOT"
        ];
        DeviceAllow = [
          "/dev/kvm rw"
          "/dev/vhost-vsock rw"
        ];
        RestrictAddressFamilies = [
          "AF_UNIX"
          "AF_INET"
          "AF_INET6"
          "AF_VSOCK"
        ];
        NoNewPrivileges = true;
        ProtectSystem = "strict";
        ProtectHome = true;
        ProtectKernelTunables = true;
        ProtectKernelModules = true;
        LockPersonality = true;
        PrivateTmp = true;
        ReadWritePaths = [
          cfg.stateDir
          "/run/alembic"
        ];
        Restart = "on-failure";
        RestartSec = "2s";
        KillMode = "mixed";
        TimeoutStopSec = 15;
      }
      // lib.optionalAttrs (lib.hasPrefix "/var/lib/" cfg.stateDir) {
        StateDirectory = lib.removePrefix "/var/lib/" cfg.stateDir;
      };
    };
  };
}
