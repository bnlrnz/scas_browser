{ pkgs ? import <nixpkgs> {} }:
pkgs.mkShell {
  buildInputs = [
    pkgs.python312
    pkgs.python312Packages.flask
    pkgs.python312Packages.wsgitools
    pkgs.python312Packages.markdown
  ];
  shellHook = ''
  '';
}
