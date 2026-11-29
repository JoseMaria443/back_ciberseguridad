{ pkgs ? import <nixpkgs> {} }:

pkgs.mkShell {
  packages = [
    (pkgs.python3.withPackages (ps: [
      ps.fastapi
      ps.uvicorn
      ps.httpx
      ps.python-dotenv
      ps.psycopg
      ps.pyjwt
      ps.pytest
    ]))
  ];
}
