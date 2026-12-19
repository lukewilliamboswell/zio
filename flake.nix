{
  description = "ZIO development and model checking";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs = { nixpkgs, ... }: {
    devShells = nixpkgs.lib.genAttrs [
      "aarch64-darwin"
      "x86_64-darwin"
      "aarch64-linux"
      "x86_64-linux"
    ] (system: {
      default = let
        pkgs = nixpkgs.legacyPackages.${system};
      in pkgs.mkShellNoCC {
        packages = [
          pkgs.zig_0_17
          pkgs.quint
        ];
      };
    });
  };
}
