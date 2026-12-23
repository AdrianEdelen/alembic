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
    in
    {
      devShells.${system}.default = pkgs.mkShell {
        packages = with pkgs; [
          nixfmt
          deadnix
          statix
          lean4
        ];
      };

      formatter.${system} = pkgs.nixfmt-tree;

      checks.${system} = {
        formatting = pkgs.runCommand "formatting" { nativeBuildInputs = [ pkgs.nixfmt ]; } ''
          cd ${self}
          find . -name '*.nix' -exec nixfmt --check {} +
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

        # Verification-integrity tests: ensure CI rejects `sorry` and invalid admission claims.
        smoke-tests = pkgs.runCommand "smoke-tests" { nativeBuildInputs = [ pkgs.lean4 ]; } ''
          cat > "$TMPDIR/sorry.lean" <<'EOF'
          theorem bogus : False := by sorry
          EOF
          if lean -DwarningAsError=true "$TMPDIR/sorry.lean" >"$TMPDIR/sorry.log" 2>&1; then
            echo "FAIL: lean accepted sorry under -DwarningAsError=true" >&2
            exit 1
          fi
          grep -q "declaration uses" "$TMPDIR/sorry.log"

          cat ${self}/proofs/GatekeeperSmoke.lean > "$TMPDIR/counterexample.lean"
          cat >> "$TMPDIR/counterexample.lean" <<'EOF'
          example :
              PureOS.GatekeeperSmoke.admitWorkspace
                { untrustedInput := true
                  hasSensitiveData := true
                  egress := .unrestricted
                  humanOverride := false } = true := rfl
          EOF
          if lean -DwarningAsError=true "$TMPDIR/counterexample.lean" >"$TMPDIR/counterexample.log" 2>&1; then
            echo "FAIL: lean accepted forbidden exfiltration workspace" >&2
            exit 1
          fi
          grep -q "Type mismatch" "$TMPDIR/counterexample.log" || grep -q "type mismatch" "$TMPDIR/counterexample.log"

          touch $out
        '';
      };
    };
}
