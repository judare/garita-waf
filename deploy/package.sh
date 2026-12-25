#!/usr/bin/env bash
# Arma en una carpeta lo que se instala en el servidor: el binario ya compilado y lo de deploy/.
#   deploy/package.sh x86_64 carpeta
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p "$2"
cp "../target/$1-unknown-linux-musl/release/waf" install.sh project.sh waf.example.toml app.example.toml waf*.service waf*.timer "$2/"
cp -r nginx "$2/"
