{
  description = "CodeRabbit CLI for ClashRS";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { self, nixpkgs }:
    let
      releases = {
        x86_64-linux = {
          platform = "linux-x64";
          hash = "sha256-oNyulT7anFVfnOuo/JfyCWtRo7tH16gCHeB7loZ9La0=";
        };
        aarch64-linux = {
          platform = "linux-arm64";
          hash = "sha256-zksvhfMMlI5iDBq3U57wCUtHQHMTa8FYrZnzppUM388=";
        };
        aarch64-darwin = {
          platform = "darwin-arm64";
          hash = "sha256-Umgu5vdWNbguSn9ajwCqSjdQlenzGzW+598WmnsjQBM=";
        };
      };
      forEachSystem = nixpkgs.lib.genAttrs (builtins.attrNames releases);
    in
    {
      packages = forEachSystem (
        system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
          release = releases.${system};
        in
        {
          default = self.packages.${system}.coderabbit;
          coderabbit = pkgs.stdenvNoCC.mkDerivation rec {
            pname = "coderabbit";
            version = "1.20261221.1";
            src = pkgs.fetchurl {
              url = "https://cli.coderabbit.ai/releases/${version}/coderabbit-${release.platform}.zip";
              inherit (release) hash;
            };

            nativeBuildInputs = [
              pkgs.unzip
              pkgs.makeWrapper
            ] ++ pkgs.lib.optional pkgs.stdenv.hostPlatform.isLinux pkgs.autoPatchelfHook;

            sourceRoot = ".";
            dontStrip = true;
            installPhase = ''
              install -Dm755 coderabbit "$out/bin/coderabbit"
              wrapProgram "$out/bin/coderabbit" \
                --set CODERABBIT_CLI_UPDATE_MANAGED true \
                --suffix PATH : "${pkgs.lib.makeBinPath [ pkgs.git ]}"
              ln -s coderabbit "$out/bin/cr"
            '';

            meta.mainProgram = "coderabbit";
          };
        }
      );

      devShells = forEachSystem (system: {
        default = nixpkgs.legacyPackages.${system}.mkShellNoCC {
          packages = [ self.packages.${system}.coderabbit ];
        };
      });
    };
}
