{ pkgs ? import <nixpkgs> {} }:
pkgs.mkShell {
  buildInputs = [
    pkgs.python314
    pkgs.python314Packages.flask
    pkgs.python314Packages.markdown
    pkgs.python314Packages.gunicorn
    pkgs.python314Packages.pytest
  ];
  shellHook = ''
  '';
}
