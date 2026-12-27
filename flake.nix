{
  description = "Ostadix, a polyglot language and runtime";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.11";

  outputs = { self, nixpkgs }:
    let
      lib = nixpkgs.lib;
      systems = [ "x86_64-linux" "aarch64-linux" "aarch64-darwin" ];
      eachSystem = build: lib.genAttrs systems (system: build nixpkgs.legacyPackages.${system});
    in
    {
      packages = eachSystem (pkgs: {
        default = pkgs.rustPlatform.buildRustPackage {
          pname = "ostadix";
          version = (lib.importTOML ./Cargo.toml).package.version;

          # Only what the build reads, so editing a document rebuilds nothing.
          src = lib.fileset.toSource {
            root = ./.;
            fileset = lib.fileset.unions [
              ./Cargo.toml
              ./Cargo.lock
              ./LICENSE
              ./NOTICE
              ./README.md
              ./apps/olang-browser-wasi
              ./build.rs
              ./crates
              ./ostadix-core
              ./rust-toolchain.toml
              ./scripts
              ./src
              ./tools/ocore-runtime/rust
            ];
          };
          cargoLock.lockFile = ./Cargo.lock;

          # The test suite needs network access and other language runtimes.
          doCheck = false;

          # Python and Bash blocks work out of the box. These come last on PATH,
          # so an interpreter the user already selected is the one that runs.
          nativeBuildInputs = [ pkgs.makeWrapper ];
          postInstall = ''
            for program in $out/bin/*; do
              wrapProgram "$program" --suffix PATH : ${lib.makeBinPath [ pkgs.python3 pkgs.bash ]}
            done
          '';

          meta = {
            description = "Polyglot language and runtime";
            homepage = "https://leeostadi.com";
            license = lib.licenses.lgpl21Only;
            mainProgram = "ostadix";
          };
        };
      });
    };
}
