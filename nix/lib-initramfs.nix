{ pkgs }:
let
  inherit (pkgs) lib;
in
{
  # Generate shell commands resolving and unpacking a declarative module closure
  # into $work/modules in lexicographical dependency load order.
  mkUnpackModulesClosure =
    kernel: rootModules:
    let
      modClosure = pkgs.makeModulesClosure {
        inherit rootModules;
        kernel = kernel.modules;
        firmware = kernel.modules;
        allowMissing = false;
      };
      modprobe = lib.getExe' pkgs.kmod "modprobe";
      xz = lib.getExe' pkgs.xz "xz";
      zstd = lib.getExe' pkgs.zstd "zstd";
      gzip = lib.getExe' pkgs.gzip "gzip";
    in
    ''
      declare -A _alembic_seen_mods=()
      _alembic_mod_idx=0
      for _alembic_root_mod in ${lib.escapeShellArgs rootModules}; do
        if ! _alembic_modprobe_out="$(${modprobe} -d ${modClosure} -S ${kernel.modDirVersion} -C /dev/null --show-depends "$_alembic_root_mod")"; then
          echo "mkUnpackModulesClosure: modprobe failed for module '$_alembic_root_mod'" >&2
          exit 1
        fi
        while read -r _alembic_action _alembic_mod_path _alembic_rest; do
          [ "$_alembic_action" = "insmod" ] || continue
          if [ -z "$_alembic_mod_path" ]; then
            echo "mkUnpackModulesClosure: empty insmod path for '$_alembic_root_mod'" >&2
            exit 1
          fi
          if [ -n "''${_alembic_seen_mods[$_alembic_mod_path]+x}" ]; then
            continue
          fi
          _alembic_seen_mods["$_alembic_mod_path"]=1
          _alembic_prefix="$(printf '%03d' "$_alembic_mod_idx")"
          _alembic_base="$(basename "$_alembic_mod_path")"
          case "$_alembic_base" in
            *.ko.xz)
              ${xz} -dc "$_alembic_mod_path" > "$work/modules/''${_alembic_prefix}-''${_alembic_base%.xz}"
              ;;
            *.ko.zst)
              ${zstd} -dc "$_alembic_mod_path" > "$work/modules/''${_alembic_prefix}-''${_alembic_base%.zst}"
              ;;
            *.ko.gz)
              ${gzip} -dc "$_alembic_mod_path" > "$work/modules/''${_alembic_prefix}-''${_alembic_base%.gz}"
              ;;
            *.ko)
              cp "$_alembic_mod_path" "$work/modules/''${_alembic_prefix}-''${_alembic_base}"
              ;;
            *)
              echo "mkUnpackModulesClosure: unsupported module format: $_alembic_mod_path" >&2
              exit 1
              ;;
          esac
          _alembic_mod_idx=$((_alembic_mod_idx + 1))
        done <<< "$_alembic_modprobe_out"
      done
    '';

  # Reproducible newc cpio + gzip -1n command for packing $work into $out.
  packInitramfsCmd = ''
    (cd "$work" && find . -print0 | LC_ALL=C sort -z | cpio --null -o -H newc --reproducible | gzip -1n > "$out")
  '';
}
