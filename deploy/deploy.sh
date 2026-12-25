#!/usr/bin/env bash
# Compila el agente que hay aquí, lo sube y lo instala (install.sh). Si el nuevo no arranca, vuelve al anterior. No toca los
# proyectos de /etc/waf: esos se instalan con project.sh.
#   WAF_SSH="ssh -i llave.pem usuario@servidor" deploy/deploy.sh
set -euo pipefail
cd "$(dirname "$0")/.."
: "${WAF_SSH:?falta WAF_SSH, por ejemplo: ssh -i llave.pem usuario@servidor}"
arch=${WAF_ARCH:-x86_64}

cargo test --quiet & tests=$!
cargo build --release --target "$arch-unknown-linux-musl"
wait "$tests"

out=$(mktemp -d); trap 'rm -rf "$out"' EXIT
deploy/package.sh "$arch" "$out"
COPYFILE_DISABLE=1 tar -cf - -C "$out" . | $WAF_SSH '
set -eu
new=$(mktemp -d); trap "sudo rm -rf $new" EXIT
tar -xf - -C "$new"
sudo WAF_PACKAGE="$new" bash "$new/install.sh"'
