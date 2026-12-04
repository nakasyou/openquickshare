{
  description = "OpenQuickShare for Linux";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/02c087f3fe673c9e317f206a627cb6b910336dbe";
    moonbit.url = "github:moonbit-community/moonbit-overlay/8f6d79252edab4de29746dd35201267904d99f19";
    moonbit.flake = false;
  };

  outputs =
    {
      self,
      nixpkgs,
      moonbit,
    }:
    let
      system = "x86_64-linux";
      pkgs = nixpkgs.legacyPackages.${system};
      toolchain = (import "${moonbit}/lib/moonbit-bin.nix" { inherit pkgs; }).latest;
    in
    {
      packages.${system} = rec {
        default = openquickshare;
        openquickshare = pkgs.callPackage ./nix/package.nix {
          inherit toolchain;
          src = self;
        };
      };
      apps.${system}.default = {
        type = "app";
        program = nixpkgs.lib.getExe self.packages.${system}.default;
      };
    };
}
