# gnosisvpn.nix - GnosisVPN package definitions
#
# Package definitions using HOPR nix-lib build tools.
# Uses nixLib.mkRustPackage for consistent, reproducible builds across platforms.
# This file replaces nix/mkPackage.nix which used crane directly.
#
# Structure:
# - Local builds: binary-gnosis_vpn (release), binary-gnosis_vpn-dev (dev)
# - Cross-compiled: binary-gnosis_vpn-{arch}-{os} for each target platform
# - QA: gnosis_vpn-test, gnosis_vpn-clippy, gnosis_vpn-docs, gnosis_vpn-licenses
{
  lib,
  nixLib,
  self,
  pkgs,
  craneLib,
  # Shell snippet appending `--cfg tokio_unstable` to CARGO_BUILD_RUSTFLAGS.
  tokioUnstableHook,
}:

let
  fs = lib.fileset;
  rev = toString (self.shortRev or self.dirtyShortRev);

  # A hash lets crane fetchgit just that commit (cachix-substitutable) instead of fetching every ref (~10 min for hoprnet); keep in sync with Cargo.lock.
  outputHashes = {
    "git+https://github.com/NordSecurity/neptun.git?tag=v3.0.8#2a8f5bea15dfbcf789c45c18e93a8b650bf3e56f" =
      "sha256-HTBWQn5pTPjlkEWg7njQzDv0Sa3T6HajyJKg0PnKt5c=";
    "git+https://github.com/hoprnet/blokli-client?rev=ee9bf4f20fade79f7e4e9af1514495f8a7095e3c#ee9bf4f20fade79f7e4e9af1514495f8a7095e3c" =
      "sha256-8GGezoH4KpN9QbEBUq85kb1Qil+Yy4TC3OZqicfH3oI=";
    "git+https://github.com/hoprnet/edge-client.git?branch=feature/core-1581-let-embedders-bind-every-node-socket-to-main#0a0f1aa9343ce61f635d008078f9e69c10c1e534" =
      "sha256-B4iNL4Pq0WKiGuMPG4uQiCFCwXtKA4Ygv+F2v/NzQ3o=";
    "git+https://github.com/hoprnet/hopr-impls?rev=5c78db6927803c5e8fab1e3253b2cd1f05046e8f#5c78db6927803c5e8fab1e3253b2cd1f05046e8f" =
      "sha256-ukjjMZFoPn/yqtwF9CAsC27O6IGgKz1qFcfmNR/ix9c=";
    "git+https://github.com/hoprnet/hopr-strategy?rev=fa9ea73b1f1c9b91f9da847e633a9e681b120df2#fa9ea73b1f1c9b91f9da847e633a9e681b120df2" =
      "sha256-MrXmUWtLikDCd211hQYu6ycvLnKdnpwoA2+EJMee54Y=";
    "git+https://github.com/hoprnet/hoprnet?branch=master#d83aa28ff902a3770ddb955fe1ba6a0305be4042" =
      "sha256-5F5GnxqKkL18dhizlQfHmr9IQVQe+3rdwFilRwVhQ6o=";
    "git+https://github.com/hoprnet/rust-libp2p?rev=f426e9a0a0b90e67f19a9dbb5c2f198fff39280d#f426e9a0a0b90e67f19a9dbb5c2f198fff39280d" =
      "sha256-O96vCjvMjtnQXkZ3CLTw52Biok8l+k9xsJ3tJpdeqH4=";
  };

  builders = nixLib.mkRustBuilders {
    rustToolchainFile = ../rust-toolchain.toml;
  };

  sources = {
    main = nixLib.mkSrc {
      inherit fs;
      root = ../.;
    };
    test = nixLib.mkTestSrc {
      inherit fs;
      root = ../.;
      extraFiles = [ ../gnosis_vpn-lib/tests/fixtures/geoip-country.mmdb ];
    };
    deps = nixLib.mkDepsSrc {
      inherit fs;
      root = ../.;
    };
    # deny.toml for the cargoDeny license check
    checks = nixLib.mkSrc {
      inherit fs;
      root = ../.;
      extraFiles = [
        ../deny.toml
      ];
    };
  };

  # Target-specific package sets for cross-compiled Linux builds.
  # pkgsCross.*.pkgsStatic gives static libraries for the target arch regardless of host,
  # preventing host/target package mixing (e.g. aarch64 host building x86_64 target).
  x86_64LinuxStaticPkgs = pkgs.pkgsCross.musl64.pkgsStatic;
  aarch64LinuxStaticPkgs = pkgs.pkgsCross.aarch64-multiplatform-musl.pkgsStatic;

  # Linux static builds require libmnl, libnftnl, and sqlite in addition to
  # the openssl+cacert that nix-lib provides by default.
  # Takes staticPkgs so native and cross builds each pull from the correct arch.
  mkLinuxStaticBuildInputs =
    staticPkgs: with staticPkgs; [
      libmnl
      libnftnl
      sqlite
    ];

  # Native Linux builds: host == target, so host's pkgsStatic is correct.
  linuxExtraBuildInputs = lib.optionals pkgs.stdenv.hostPlatform.isLinux (
    mkLinuxStaticBuildInputs pkgs.pkgsStatic
  );

  # Parameters required for musl static builds that nix-lib does not cover.
  # nix-lib handles: CARGO_BUILD_TARGET, CARGO_TARGET_*_LINKER, +crt-static, openssl paths.
  # These must be applied via overrideAttrs since rust-package.nix drops unknown attrs
  # before they reach mkDerivation.
  # Takes staticPkgs so each target arch supplies its own correct library paths
  # instead of pulling from the host's pkgs.pkgsStatic.
  mkLinuxStaticEnv = staticPkgs: {
    # musl is incompatible with the fortify hardening flag
    hardeningDisable = [ "fortify" ];
    # tell libsqlite3-sys to locate sqlite via pkg-config
    LIBSQLITE3_SYS_USE_PKG_CONFIG = "1";
    # give mnl-sys / nftnl-sys direct lib dirs; pkg-config can fail in cross contexts
    LIBMNL_LIB_DIR = "${staticPkgs.libmnl}/lib";
    LIBNFTNL_LIB_DIR = "${staticPkgs.libnftnl}/lib";
    PKG_CONFIG_PATH = lib.concatStringsSep ":" [
      "${staticPkgs.openssl.dev}/lib/pkgconfig"
      "${staticPkgs.sqlite.dev}/lib/pkgconfig"
      "${staticPkgs.libmnl}/lib/pkgconfig"
      "${staticPkgs.libnftnl}/lib/pkgconfig"
    ];
  };

  # Stamps env onto both the package and its internal cargoArtifacts so the
  # deps-only cache and the final build share the same environment.
  mkWithStaticEnv =
    env: drv:
    drv.overrideAttrs (
      prev:
      env
      // {
        cargoArtifacts =
          if prev.cargoArtifacts != null then prev.cargoArtifacts.overrideAttrs (_: env) else null;
      }
    );

  # Root embeds this object; BPF bytecode is arch-neutral, so every Linux target shares one build.
  workerMarkBpf =
    pkgs.runCommand "gnosisvpn-worker-mark-bpf"
      {
        nativeBuildInputs = [ pkgs.llvmPackages.clang-unwrapped ];
      }
      ''
        mkdir -p $out
        clang -O2 -target bpf -I${pkgs.linuxHeaders}/include \
          -c ${../gnosis_vpn-root/bpf/worker_mark.c} -o $out/worker_mark.o
      '';
  workerMarkBpfEnv = lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
    GNOSISVPN_WORKER_MARK_BPF = "${workerMarkBpf}/worker_mark.o";
  };

  # Flags that activate Tokio's improved cooperative yielding (the config that
  # produced the validated multi-hop throughput). `--check-cfg` keeps the cfg
  # from tripping `-D warnings`.
  tokioUnstableRustflags = "--cfg tokio_unstable --check-cfg cfg(tokio_unstable)";

  # Appends the tokio_unstable flags to CARGO_BUILD_RUSTFLAGS on BOTH the package
  # and its cargoArtifacts (deps-only cache). nix-lib's rust-builder.nix sets
  # CARGO_BUILD_RUSTFLAGS as a derivation env var (linker flag / +crt-static),
  # which *replaces* `.cargo/config.toml`'s `[build] rustflags` — so the tokio
  # flags must be appended here to reach rustc for nix package builds. Reading
  # `prev.CARGO_BUILD_RUSTFLAGS` preserves nix-lib's linker/static flags and works
  # across local, cross-Linux, and Darwin builders. Applied as the innermost
  # wrapper so deps and final stay consistent regardless of outer wrappers.
  # Also points root's `include_bytes!` at the worker mark BPF object.
  withBuildEnv =
    drv:
    let
      append = prev: "${prev.CARGO_BUILD_RUSTFLAGS or ""} ${tokioUnstableRustflags}";
    in
    drv.overrideAttrs (
      prev:
      {
        CARGO_BUILD_RUSTFLAGS = append prev;
      }
      // workerMarkBpfEnv
      // {
        cargoArtifacts =
          if prev.cargoArtifacts != null then
            prev.cargoArtifacts.overrideAttrs (depsPrev: {
              CARGO_BUILD_RUSTFLAGS = append depsPrev;
            })
          else
            null;
      }
    );

  # CC/CXX are arch-specific: cc-rs uses them to compile C code in build.rs scripts.
  withX86_64LinuxStaticEnv = mkWithStaticEnv (
    mkLinuxStaticEnv x86_64LinuxStaticPkgs
    // {
      CC_x86_64_unknown_linux_musl = "${x86_64LinuxStaticPkgs.stdenv.cc}/bin/x86_64-unknown-linux-musl-gcc";
      CXX_x86_64_unknown_linux_musl = "${x86_64LinuxStaticPkgs.stdenv.cc}/bin/x86_64-unknown-linux-musl-g++";
    }
  );

  withAarch64LinuxStaticEnv = mkWithStaticEnv (
    mkLinuxStaticEnv aarch64LinuxStaticPkgs
    // {
      CC_aarch64_unknown_linux_musl = "${aarch64LinuxStaticPkgs.stdenv.cc}/bin/aarch64-unknown-linux-musl-gcc";
      CXX_aarch64_unknown_linux_musl = "${aarch64LinuxStaticPkgs.stdenv.cc}/bin/aarch64-unknown-linux-musl-g++";
    }
  );

  # Darwin: set CARGO_BUILD_RUSTFLAGS with +crt-static and system libiconv flags,
  # overriding any value previously set by nix-lib, then rewrite any Nix store
  # libiconv references to /usr/lib so the binary works outside of Nix.
  withDarwinStaticFlags =
    drv:
    drv.overrideAttrs (prev: {
      # Append any flags already on the final derivation (notably the
      # tokio_unstable cfg stamped by withBuildEnv) so replacing the base
      # flags here does not drop them.
      CARGO_BUILD_RUSTFLAGS =
        "-C target-feature=+crt-static -C link-arg=-L/usr/lib -C link-arg=-liconv"
        + lib.optionalString (prev ? CARGO_BUILD_RUSTFLAGS) " ${prev.CARGO_BUILD_RUSTFLAGS}";

      postInstall =
        lib.optionalString (prev ? postInstall && prev.postInstall != null) prev.postInstall
        + ''
          for bin in $(find "$out/bin" -type f); do
            # awk, not grep: no match must not fail the build under pipefail
            linked_iconv=$(otool -L "$bin" | awk '/\/nix\/store\/.*libiconv.*dylib/ {print $1}')

            if [ -n "$linked_iconv" ]; then
              echo "Rewriting $bin - found nix libiconv reference: $linked_iconv"
              install_name_tool -change "$linked_iconv" "/usr/lib/libiconv.2.dylib" "$bin"
              echo "Fixed libiconv path"
            else
              echo "Not rewriting $bin - no nix libiconv reference found"
            fi
          done
        '';
    });

  # Selects the `pix-test` deposit pool on the root and worker crates; `pix-curvy` is the default.
  pixTestCargoArgs = "--no-default-features --features gnosis_vpn-root/pix-test,gnosis_vpn-worker/pix-test";

  mkGnosisvpnBuildArgs =
    {
      src,
      depsSrc,
      extraCargoArgs ? "",
    }:
    {
      inherit
        src
        depsSrc
        rev
        outputHashes
        ;
      # prependPackageName=false: skip the automatic `-p gnosis_vpn` that nix-lib
      # derives from [workspace.metadata.crane] name — it has no matching package
      # since the workspace uses a wildcard `members = ["gnosis_vpn*"]`.
      # The --bin flags below are sufficient to select the right binaries.
      prependPackageName = false;
      cargoExtraArgs = "--bin gnosis_vpn-root --bin gnosis_vpn-worker --bin gnosis_vpn-ctl ${extraCargoArgs}";
      cargoToml = ../Cargo.toml;
      extraBuildInputs = linuxExtraBuildInputs;
    };

  # Adds bash/fish/zsh completions by running the built binary in postInstall.
  # Only applied to native (local) builds — cross-compiled binaries can't be executed on the host.
  withShellCompletions =
    drv:
    drv.overrideAttrs (prev: {
      nativeBuildInputs = (prev.nativeBuildInputs or [ ]) ++ [ pkgs.installShellFiles ];
      postInstall =
        lib.optionalString (prev ? postInstall && prev.postInstall != null) prev.postInstall
        + ''
          installShellCompletion --cmd gnosis_vpn-ctl \
            --bash <($out/bin/gnosis_vpn-ctl completions bash) \
            --fish <($out/bin/gnosis_vpn-ctl completions fish) \
            --zsh  <($out/bin/gnosis_vpn-ctl completions zsh)
        '';
    });
in
{
  # Local builds

  # binary-gnosis_vpn (renamed from gnosis_vpn-release)
  binary-gnosis_vpn = withShellCompletions (
    withBuildEnv (
      builders.local.callPackage nixLib.mkRustPackage (mkGnosisvpnBuildArgs {
        src = sources.main;
        depsSrc = sources.deps;
      })
    )
  );

  # binary-gnosis_vpn-dev (renamed from gnosis_vpn-dev)
  binary-gnosis_vpn-dev = withShellCompletions (
    withBuildEnv (
      builders.local.callPackage nixLib.mkRustPackage (
        (mkGnosisvpnBuildArgs {
          src = sources.main;
          depsSrc = sources.deps;
        })
        // {
          CARGO_PROFILE = "dev";
        }
      )
    )
  );

  # Cross-compiled — x86_64 Linux
  binary-gnosis_vpn-x86_64-linux = withX86_64LinuxStaticEnv (
    withBuildEnv (
      builders.x86_64-linux.callPackage nixLib.mkRustPackage (
        (mkGnosisvpnBuildArgs {
          src = sources.main;
          depsSrc = sources.deps;
        })
        // {
          extraBuildInputs = mkLinuxStaticBuildInputs x86_64LinuxStaticPkgs;
        }
      )
    )
  );

  # The same binaries on the `pix-test` PIX deposit pool (secp256k1, visible on-chain transfers)
  # instead of the default `pix-curvy`. For testing against `pix-test` Exits only, e.g. a
  # localcluster built with hoprd's `strategy-pix-test`; the curve is never negotiated, so neither
  # pool's Exits accept the other's clients.
  binary-gnosis_vpn-pix-test-x86_64-linux = withX86_64LinuxStaticEnv (
    withBuildEnv (
      builders.x86_64-linux.callPackage nixLib.mkRustPackage (
        (mkGnosisvpnBuildArgs {
          src = sources.main;
          depsSrc = sources.deps;
          extraCargoArgs = pixTestCargoArgs;
        })
        // {
          extraBuildInputs = mkLinuxStaticBuildInputs x86_64LinuxStaticPkgs;
        }
      )
    )
  );

  binary-gnosis_vpn-x86_64-linux-dev = withX86_64LinuxStaticEnv (
    withBuildEnv (
      builders.x86_64-linux.callPackage nixLib.mkRustPackage (
        (mkGnosisvpnBuildArgs {
          src = sources.main;
          depsSrc = sources.deps;
        })
        // {
          CARGO_PROFILE = "dev";
          extraBuildInputs = mkLinuxStaticBuildInputs x86_64LinuxStaticPkgs;
        }
      )
    )
  );

  # Cross-compiled — aarch64 Linux
  binary-gnosis_vpn-aarch64-linux = withAarch64LinuxStaticEnv (
    withBuildEnv (
      builders.aarch64-linux.callPackage nixLib.mkRustPackage (
        (mkGnosisvpnBuildArgs {
          src = sources.main;
          depsSrc = sources.deps;
        })
        // {
          extraBuildInputs = mkLinuxStaticBuildInputs aarch64LinuxStaticPkgs;
        }
      )
    )
  );

  binary-gnosis_vpn-aarch64-linux-dev = withAarch64LinuxStaticEnv (
    withBuildEnv (
      builders.aarch64-linux.callPackage nixLib.mkRustPackage (
        (mkGnosisvpnBuildArgs {
          src = sources.main;
          depsSrc = sources.deps;
        })
        // {
          CARGO_PROFILE = "dev";
          extraBuildInputs = mkLinuxStaticBuildInputs aarch64LinuxStaticPkgs;
        }
      )
    )
  );

  # System test runner binary only. CI builds this alongside the already-built
  # binary-gnosis_vpn-x86_64-linux and runs system tests against that release
  # artifact directly, instead of recompiling root/worker/ctl a second time
  # here just to have a worker binary to test against.
  # Static musl like the release binaries, so it also runs on hosts without Nix.
  binary-gnosis_vpn-system_tests = withX86_64LinuxStaticEnv (
    withBuildEnv (
      builders.x86_64-linux.callPackage nixLib.mkRustPackage (
        (mkGnosisvpnBuildArgs {
          src = sources.main;
          depsSrc = sources.deps;
        })
        // {
          cargoExtraArgs = "--bin gnosis_vpn-system_tests";
          extraBuildInputs = mkLinuxStaticBuildInputs x86_64LinuxStaticPkgs;
        }
      )
    )
  );

  # Tests / QA
  gnosis_vpn-test = withBuildEnv (
    builders.local.callPackage nixLib.mkRustPackage (
      (mkGnosisvpnBuildArgs {
        src = sources.test;
        depsSrc = sources.deps;
      })
      // {
        runTests = true;
      }
    )
  );

  gnosis_vpn-clippy = withBuildEnv (
    builders.local.callPackage nixLib.mkRustPackage (
      (mkGnosisvpnBuildArgs {
        src = sources.main;
        depsSrc = sources.deps;
      })
      // {
        runClippy = true;
      }
    )
  );

  # Lints the `pix-test` build, which nothing else compiles, so code that only builds on the
  # Curvy pool fails here rather than in the next `pix-test` build.
  gnosis_vpn-clippy-pix-test = withBuildEnv (
    builders.local.callPackage nixLib.mkRustPackage (
      (mkGnosisvpnBuildArgs {
        src = sources.main;
        depsSrc = sources.deps;
        extraCargoArgs = pixTestCargoArgs;
      })
      // {
        runClippy = true;
      }
    )
  );

  gnosis_vpn-docs = withBuildEnv (
    builders.localNightly.callPackage nixLib.mkRustPackage (
      (mkGnosisvpnBuildArgs {
        src = sources.main;
        depsSrc = sources.deps;
      })
      // {
        buildDocs = true;
      }
    )
  );

  # Audit licenses
  gnosis_vpn-licenses = craneLib.cargoDeny {
    src = sources.checks;
  };

  # Exposed for the devShell, whose cargo builds embed it too.
  worker-mark-bpf = workerMarkBpf;
}
// lib.optionalAttrs pkgs.stdenv.hostPlatform.isDarwin {
  # macOS — aarch64 (only available on Darwin hosts; cctools is Darwin-only)
  binary-gnosis_vpn-aarch64-darwin = withDarwinStaticFlags (
    withBuildEnv (
      builders.aarch64-darwin.callPackage nixLib.mkRustPackage (mkGnosisvpnBuildArgs {
        src = sources.main;
        depsSrc = sources.deps;
      })
    )
  );

  binary-gnosis_vpn-aarch64-darwin-dev = withDarwinStaticFlags (
    withBuildEnv (
      builders.aarch64-darwin.callPackage nixLib.mkRustPackage (
        (mkGnosisvpnBuildArgs {
          src = sources.main;
          depsSrc = sources.deps;
        })
        // {
          CARGO_PROFILE = "dev";
        }
      )
    )
  );
}
