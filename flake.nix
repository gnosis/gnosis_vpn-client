{
  description = "Gnosis VPN client service";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";
    flake-parts = {
      url = "github:hercules-ci/flake-parts";
    };
    # crane's repo history is huge (500k+ objects); the plain github: fetcher
    # falls back to a full unshallow git clone of it on every job. Fetching
    # it as a shallow git input instead keeps this to a few MiB.
    crane = {
      url = "git+https://github.com/ipetkov/crane.git?shallow=1";
    };

    pre-commit.url = "github:cachix/git-hooks.nix";
    pre-commit.inputs.nixpkgs.follows = "nixpkgs";

    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };

    nix-lib = {
      url = "github:hoprnet/nix-lib/1409f8caa2666afcf575dd5e05d5a8c521f5c1d6";
      inputs.nixpkgs.follows = "nixpkgs";
      # Our nixpkgs is already unstable; following avoids a second nixpkgs fetch per job.
      inputs.nixpkgs-unstable.follows = "nixpkgs";
      inputs.flake-parts.follows = "flake-parts";
      inputs.crane.follows = "crane";
      inputs.rust-overlay.follows = "rust-overlay";
    };

    gnosis_vpn-testenv = {
      url = "github:gnosis/gnosis_vpn-testenv";
      flake = false;
    };
  };

  outputs =
    inputs@{
      self,
      flake-parts,
      nixpkgs,
      rust-overlay,
      crane,
      pre-commit,
      nix-lib,
      ...
    }:
    flake-parts.lib.mkFlake { inherit inputs; } {
      imports = [
        inputs.nix-lib.flakeModules.default
      ];
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "aarch64-darwin"
      ];
      perSystem =
        {
          config,
          self',
          inputs',
          lib,
          system,
          ...
        }:
        let
          pkgs = import nixpkgs {
            localSystem = system;
            overlays = [ (import rust-overlay) ];
          };

          nixLib = nix-lib.lib.${system};

          craneLib = (crane.mkLib pkgs).overrideToolchain (
            p:
            (p.rust-bin.fromRustupToolchainFile ./rust-toolchain.toml).override {
              targets = [ ];
            }
          );

          # Build with `--cfg tokio_unstable` so Tokio's improved cooperative
          # yielding is active (the config that produced the validated throughput).
          # nix-lib's shells/builds set CARGO_BUILD_RUSTFLAGS (linker flag), which
          # *replaces* `.cargo/config.toml`'s `[build]` table, so append the tokio
          # flags there to keep them alongside the linker flag. `--check-cfg` keeps
          # the flag from tripping `-D warnings`.
          tokioUnstableHook = ''
            export CARGO_BUILD_RUSTFLAGS="''${CARGO_BUILD_RUSTFLAGS:-} --cfg tokio_unstable --check-cfg cfg(tokio_unstable)"
          '';

          gnosisvpnPackages = import ./nix/gnosisvpn.nix {
            inherit
              lib
              nixLib
              self
              pkgs
              craneLib
              tokioUnstableHook
              ;
          };

          pre-commit-check = pre-commit.lib.${system}.run {
            src = ./.;
            hooks = {
              # https://github.com/cachix/git-hooks.nix
              treefmt.enable = false;
              treefmt.package = config.treefmt.build.wrapper;
              check-executables-have-shebangs.enable = true;
              check-shebang-scripts-are-executable.enable = true;
              check-case-conflicts.enable = true;
              check-symlinks.enable = true;
              check-merge-conflicts.enable = true;
              check-added-large-files.enable = true;
              # commitizen 4.13.9 fails to build against Python 3.14 in this nixpkgs revision.
              commitizen.enable = false;
            };
            tools = pkgs;
            excludes = [ ];
          };

        in
        {
          # nix-lib's flake module sets up treefmt and formatter automatically.
          # Use nix-lib.treefmt to extend it with project-specific settings.
          # nix-lib already covers: rustfmt, nixfmt, taplo, yamlfmt, shfmt, prettier, ruff-format.
          nix-lib.treefmt = {
            projectRootFile = "LICENSE";
            globalExcludes = [
              "modules/*"
            ];
            extraFormatters = {
              programs.deno.enable = true;
              settings.formatter.deno.excludes = [
                "*.md"
                "*.toml"
                "*.yml"
                "*.yaml"
              ];
              programs.shellcheck.enable = true;
              programs.shfmt.indent_size = 4;
              programs.nixfmt.enable = true;
            };
          };

          checks = {
            inherit (gnosisvpnPackages)
              gnosis_vpn-clippy
              gnosis_vpn-clippy-pix-test
              gnosis_vpn-docs
              gnosis_vpn-test
              gnosis_vpn-licenses
              ;
          };

          apps.audit = nixLib.mkAuditApp { rustToolchainFile = ./rust-toolchain.toml; };

          packages = {
            inherit (gnosisvpnPackages)
              binary-gnosis_vpn
              binary-gnosis_vpn-dev
              binary-gnosis_vpn-x86_64-linux
              binary-gnosis_vpn-x86_64-linux-dev
              binary-gnosis_vpn-pix-test-x86_64-linux
              binary-gnosis_vpn-aarch64-linux
              binary-gnosis_vpn-aarch64-linux-dev
              binary-gnosis_vpn-system_tests
              ;
            inherit pre-commit-check;
            # The system test runs the connectivity checks of the manual smoke rounds
            vpn-smoke-test = pkgs.runCommand "vpn-smoke-test" { } ''
              install -Dm755 ${inputs.gnosis_vpn-testenv}/scripts/vpn-smoke-test.sh $out/bin/vpn-smoke-test
            '';
            default = gnosisvpnPackages.binary-gnosis_vpn;
          }
          // lib.optionalAttrs pkgs.stdenv.hostPlatform.isDarwin {
            inherit (gnosisvpnPackages)
              binary-gnosis_vpn-aarch64-darwin
              binary-gnosis_vpn-aarch64-darwin-dev
              ;
          };

          devShells.default = craneLib.devShell (
            {
              inherit pre-commit-check;
              checks = self.checks.${system};

              # Keep `--cfg tokio_unstable` on interactive `cargo` invocations too.
              shellHook = tokioUnstableHook;

              packages = [
                pkgs.cargo-machete
                pkgs.cargo-shear
                pkgs.jq
                pkgs.just
                pkgs.nix-prefetch-git
                pkgs.rust-analyzer
                pkgs.xxd
              ]
              ++ lib.attrValues config.treefmt.build.programs;

              VERGEN_GIT_SHA = toString (self.shortRev or self.dirtyShortRev);
            }
            // lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
              # Point mnl-sys and nftnl-sys directly to static library dirs,
              # bypassing pkg-config which can fail in cross-compilation contexts
              LIBMNL_LIB_DIR = "${pkgs.pkgsStatic.libmnl}/lib";
              LIBNFTNL_LIB_DIR = "${pkgs.pkgsStatic.libnftnl}/lib";
              GNOSISVPN_WORKER_MARK_BPF = "${gnosisvpnPackages.worker-mark-bpf}/worker_mark.o";
            }
          );

        };
      flake = { };
    };
}
